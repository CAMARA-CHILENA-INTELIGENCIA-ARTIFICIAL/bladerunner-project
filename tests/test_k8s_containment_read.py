# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``check_containment``: what the granter reads again on an order of the engine (ADR-016 item 7).

Every fact comes from its own reads of the API, compared with the session's contain Role (the pod
and its owners, by uid) and with the form the order carries. It writes nothing. What it cannot read
whole is a refusal, never a fact: the engine then holds the containment unverified."""

from __future__ import annotations

import copy
import json
import threading
from typing import Any

import pytest

from bladerunner.k8s.client import ApiError, TransportError
from bladerunner.k8s.granter import GRANT_ACTIONS, MAX_READINGS, Granter
from bladerunner.k8s.isolate import isolation_policy
from bladerunner.k8s.receiver import make_order_server
from bladerunner.k8s.session_rbac import ContainScope, Owner, contain_role
from bladerunner.policy.capability import (
    KIND_GRANT,
    OrderIsolation,
    OrderKey,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.containment import MAX_NAMES, Reading
from bladerunner.policy.grants import GrantSender
from tests.k8s_fakes import SpyClient

K_GRANT = OrderKey(b"g" * 32)
NOW = 1_800_000_000.0
SESSION = "hs-0123456789abcdef"
NS = "agents"
HASH = "5f8c5f8c"
POD = Owner("agent-7d9f-abcde", "0b5e7f9a-1111-4222-8333-944455556666")
RS = Owner("agent-7d9f", "1b5e7f9a-1111-4222-8333-944455556666")
DEPLOY = Owner("agent", "2b5e7f9a-1111-4222-8333-944455556666")
HPA = Owner("agent", "3b5e7f9a-1111-4222-8333-944455556666")
SCOPE = ContainScope(pod=POD, replicaset=RS, deployment=DEPLOY, hpa=HPA)
OTHER_UID = "9b5e7f9a-1111-4222-8333-944455556666"
WIDE = OrderIsolation("wide", HASH)
NARROW = OrderIsolation("narrow")
CALICO = f"/apis/crd.projectcalico.org/v1/namespaces/{NS}/networkpolicies"
POLICY = f"{CALICO}/br-{SESSION}-isolate"
PODS = f"/api/v1/namespaces/{NS}/pods"
POD_PATH = f"{PODS}/{POD.name}"
ROLE = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{NS}/roles/br-{SESSION}-contain"
RS_PATH = f"/apis/apps/v1/namespaces/{NS}/replicasets/{RS.name}"
DEPLOY_PATH = f"/apis/apps/v1/namespaces/{NS}/deployments/{DEPLOY.name}"
HPAS = f"/apis/autoscaling/v2/namespaces/{NS}/horizontalpodautoscalers"
TARGET = OrderTarget(kind="Pod", namespace=NS, name=POD.name, uid=POD.uid)
STARTED, STOP_STARTED, STOPPED = (
    "2027-01-15T07:50:00Z",
    "2027-01-15T07:58:00Z",
    "2027-01-15T07:58:01Z",
)
FINISHED = 1_799_999_881  # STOPPED, in seconds


def pod(
    name: str = POD.name,
    uid: str = POD.uid,
    *,
    phase: str = "Running",
    label: str | None = SESSION,
    owner: Owner | None = RS,
) -> dict[str, Any]:
    labels = {"app": "agent", "pod-template-hash": HASH}
    if label is not None:
        labels["bladerunner.io/quarantine"] = label
    metadata: dict[str, Any] = {"name": name, "uid": uid, "labels": labels}
    if owner is not None:
        metadata["ownerReferences"] = [
            {
                "apiVersion": "apps/v1",
                "kind": "ReplicaSet",
                "name": owner.name,
                "uid": owner.uid,
                "controller": True,
            }
        ]
    return {
        "metadata": metadata,
        "spec": {
            "shareProcessNamespace": True,
            "containers": [{"name": "agent"}],
            "ephemeralContainers": [
                {
                    "name": f"br-sensor-{SESSION}",
                    "securityContext": {"runAsUser": 61000, "runAsGroup": 61000},
                },
                {"name": f"br-stop-{SESSION}-1"},
            ],
        },
        "status": {
            "phase": phase,
            "containerStatuses": [
                {
                    "name": "agent",
                    "restartCount": 0,
                    "state": {"running": {"startedAt": STARTED}},
                }
            ],
            "ephemeralContainerStatuses": [
                {
                    "name": f"br-sensor-{SESSION}",
                    "state": {"running": {"startedAt": STARTED}},
                },
                {
                    "name": f"br-stop-{SESSION}-1",
                    "state": {
                        "terminated": {
                            "exitCode": 7,
                            "startedAt": STOP_STARTED,
                            "finishedAt": STOPPED,
                        }
                    },
                },
            ],
        },
    }


def world(form: OrderIsolation = WIDE) -> dict[str, Any]:
    """The API's objects while a rung 1 holds."""
    policy = isolation_policy(SESSION, NS, form)
    policy["spec"]["tier"] = "default"  # the CRD adds it
    return {
        ROLE: contain_role(
            session_id=SESSION,
            namespace=NS,
            scope=SCOPE,
            expires_at=int(NOW) + 600,
            template_hash=form.hash,
        ),
        POD_PATH: pod(),
        PODS: {"items": [pod()]},
        RS_PATH: {
            "metadata": {"name": RS.name, "uid": RS.uid},
            "spec": {"selector": {"matchLabels": {"app": "agent", "pod-template-hash": HASH}}},
        },
        POLICY: policy,
        CALICO: {"items": [copy.deepcopy(policy)]},
        DEPLOY_PATH: {
            "metadata": {"name": DEPLOY.name, "uid": DEPLOY.uid},
            "spec": {"paused": True},
        },
        HPAS: {
            "items": [
                {
                    "metadata": {"name": HPA.name, "uid": HPA.uid},
                    "spec": {
                        "behavior": {
                            "scaleUp": {"selectPolicy": "Disabled"},
                            "scaleDown": {"selectPolicy": "Disabled"},
                        }
                    },
                }
            ]
        },
    }


def envelope(form: OrderIsolation = WIDE, target: OrderTarget = TARGET) -> bytes:
    order = new_order(
        kind=KIND_GRANT,
        session_id=SESSION,
        decision_id=None,
        action="check_containment",
        target=target,
        now=NOW,
        isolation=form,
    )
    return sign_order(K_GRANT, order)


def ask(
    objects: dict[str, Any], form: OrderIsolation = WIDE, target: OrderTarget = TARGET
) -> tuple[Any, SpyClient]:
    spy = SpyClient(objects)
    granter = Granter(spy, K_GRANT, namespaces=frozenset({NS}), clock=lambda: NOW)
    return granter.perform(envelope(form, target)), spy


def read(objects: dict[str, Any], form: OrderIsolation = WIDE) -> Reading:
    outcome, _ = ask(objects, form)
    assert (outcome.ok, outcome.detail) == (True, "read"), outcome
    return Reading.read(json.loads(json.dumps(outcome.containment)))


def test_the_granter_reads_a_containment_that_holds() -> None:
    found = read(world())
    assert found == Reading(
        target="running",
        labelled=True,
        policy="in_place",
        others=0,
        others_open=0,
        other_pods=(),
        others_known=True,
        earlier=0,
        earlier_policies=(),
        earlier_open=0,
        earlier_known=True,
        shared=True,
        sensor=f"br-sensor-{SESSION}",
        stopper="ended",
        stopper_exit=7,
        stopper_finished=FINISHED,
        resumed=False,
        restarted=False,
        restart_unknown=False,
        deployment_pin="pinned",
        hpa_pin="pinned",
    )


def test_the_reading_is_a_read_only_action_of_its_own() -> None:
    assert "check_containment" in GRANT_ACTIONS
    _, spy = ask(world())
    assert {method for method, *_ in spy.calls} == {"GET"}


@pytest.mark.parametrize("gone", ["pod", "policy"])
def test_what_the_api_no_longer_has_is_a_fact(gone: str) -> None:
    objects = world()
    if gone == "pod":
        del objects[POD_PATH]
        objects[PODS] = {"items": []}
        assert read(objects).target == "gone"
        return
    del objects[POLICY]
    objects[CALICO] = {"items": []}
    assert read(objects).policy == "missing"


@pytest.mark.parametrize(
    ("phase", "target"),
    [
        ("Running", "running"),
        ("Failed", "ended"),
        ("Succeeded", "ended"),
        ("Pending", "not_running"),
        ("Unknown", "not_running"),
        (None, "not_running"),
    ],
)
def test_only_a_running_pod_is_running(phase: Any, target: str) -> None:
    """An evicted pod keeps its uid in phase Failed: the uid alone proves nothing."""
    objects = world()
    objects[POD_PATH] = pod(phase=phase)
    assert read(objects).target == target


def test_another_uid_under_the_name_is_recreated_and_counts_as_another_pod() -> None:
    objects = world()
    objects[POD_PATH] = pod(uid=OTHER_UID, label=None, owner=None)
    objects[PODS] = {"items": []}
    found = read(objects, WIDE)
    assert (found.target, found.labelled, found.others, found.others_open) == (
        "recreated",
        False,
        1,
        0,  # the wide policy matches its template hash
    )
    narrow = world(NARROW)
    narrow[POD_PATH], narrow[PODS] = objects[POD_PATH], objects[PODS]
    assert read(narrow, NARROW).others_open == 1


@pytest.mark.parametrize("label", [None, "hs-ffffffffffffffff"])
def test_the_label_is_this_sessions_or_it_is_not_there(label: str | None) -> None:
    objects = world()
    objects[POD_PATH] = pod(label=label)
    assert read(objects).labelled is False


def test_the_policy_is_compared_with_the_orders_form_not_the_roles() -> None:
    """ADR-016 item 2: from the creation of the policy on, the form decided is fixed."""
    objects = world(NARROW)
    objects[ROLE] = world(WIDE)[ROLE]
    assert read(objects, NARROW).policy == "in_place"
    assert read(objects, WIDE).policy == "differs"


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.update(selector="all()"),
        lambda s: s.update(order=20),
        lambda s: s.update(tier="platform"),
        lambda s: s.update(egress=[{"action": "Allow"}]),
        lambda s: s.update(types=["Ingress"]),
        lambda s: s.update(extra=True),
    ],
)
def test_a_policy_with_another_spec_differs(change: Any) -> None:
    objects = world()
    change(objects[POLICY]["spec"])
    assert read(objects).policy == "differs"


def test_the_other_live_pods_of_the_replicaset_and_which_are_open() -> None:
    other = pod("agent-7d9f-zzzzz", OTHER_UID, label=None)
    ended = pod("agent-7d9f-yyyyy", "8b5e7f9a-1111-4222-8333-944455556666", phase="Failed")
    foreign = pod("else-1", "7b5e7f9a-1111-4222-8333-944455556666", owner=DEPLOY)
    for form, left_open in ((WIDE, 0), (NARROW, 1)):
        objects = world(form)
        objects[PODS] = {"items": [pod(), other, ended, foreign]}
        found = read(objects, form)
        assert (found.others, found.others_open, found.other_pods) == (
            1,
            left_open,
            ("agent-7d9f-zzzzz",),
        )


def test_no_other_pod_is_covered_by_a_policy_that_is_not_there() -> None:
    objects = world()
    objects[PODS] = {"items": [pod(), pod("agent-7d9f-zzzzz", OTHER_UID)]}
    del objects[POLICY]
    objects[CALICO] = {"items": []}
    assert read(objects).others_open == 1


def test_many_other_pods_are_counted_and_the_names_bounded() -> None:
    objects = world()
    objects[PODS] = {
        "items": [pod(f"agent-7d9f-{i:05d}", f"{i:08x}-1111-4222-8333-944455556666") for i in range(30)]
    }  # fmt: skip
    found = read(objects)
    assert (found.others, len(found.other_pods)) == (30, MAX_NAMES)


def test_the_policies_evaluated_before_ours_are_listed() -> None:
    def other(name: str, **spec: Any) -> dict[str, Any]:
        return {"metadata": {"name": name}, "spec": {"selector": "all()", **spec}}

    objects = world()
    objects[CALICO]["items"] += [
        other("a-first", order=5),
        other("a-tie", order=10),  # the same order: the name decides, and "a" goes first
        other("z-tie", order=10),
        other("last", order=500),
        other("no-order"),
        other("tiered", order=900, tier="platform"),
    ]
    found = read(objects)
    assert (found.earlier, found.earlier_policies) == (3, ("a-first", "a-tie", "tiered"))


@pytest.mark.parametrize(
    ("spec", "share"), [({"shareProcessNamespace": False}, False), ({}, False)]
)
def test_the_shared_process_namespace_is_read_from_the_pod(
    spec: dict[str, Any], share: bool
) -> None:
    objects = world()
    del objects[POD_PATH]["spec"]["shareProcessNamespace"]
    objects[POD_PATH]["spec"].update(spec)
    assert read(objects).shared is share


def _stop(objects: dict[str, Any]) -> dict[str, Any]:
    state: dict[str, Any] = objects[POD_PATH]["status"]["ephemeralContainerStatuses"][1]["state"]
    return state


def test_the_stopper_status_is_parsed_as_hostile_and_bounded() -> None:
    """In the place of the plan's log test: ADR-016 item 6 took ``pods/log`` away, so what is read
    of the stopper is its container's state, and nothing of it but a known shape is believed."""
    long = "x" * 100_000
    for value in (long, None, True, -1, 2**40, "0", [0], {"a": 1}, 7.0):
        objects = world()
        _stop(objects)["terminated"]["exitCode"] = value
        assert read(objects).stopper_exit is None, value
    for value in (long, None, 0, "2027-01-15", "2027-13-45T99:99:99Z", STOPPED + "\n", "now"):
        objects = world()
        _stop(objects)["terminated"]["finishedAt"] = value
        found = read(objects)
        assert (found.stopper, found.stopper_finished) == ("ended", None), value
    objects = world()
    _stop(objects)["terminated"]["message"] = long
    assert read(objects).stopper_finished == FINISHED
    assert long not in json.dumps(ask(objects)[0].containment)


@pytest.mark.parametrize("state", [{"running": {"startedAt": STOP_STARTED}}, {"waiting": {}}, {}])
def test_a_stopper_that_has_not_ended_is_live(state: dict[str, Any]) -> None:
    objects = world()
    objects[POD_PATH]["status"]["ephemeralContainerStatuses"][1]["state"] = state
    found = read(objects)
    assert (found.stopper, found.stopper_exit, found.stopper_finished) == ("live", None, None)


def test_no_stopper_of_the_session_is_none() -> None:
    objects = world()
    for part, key in (("spec", "ephemeralContainers"), ("status", "ephemeralContainerStatuses")):
        objects[POD_PATH][part][key][1]["name"] = "br-stop-hs-ffffffffffffffff-1"
    assert read(objects).stopper == "none"


def _add(objects: dict[str, Any], name: str, state: dict[str, Any], uid: int | None = None) -> None:
    container: dict[str, Any] = {"name": name}
    if uid is not None:
        container["securityContext"] = {"runAsUser": uid, "runAsGroup": uid}
    objects[POD_PATH]["spec"]["ephemeralContainers"].append(container)
    objects[POD_PATH]["status"]["ephemeralContainerStatuses"].append({"name": name, "state": state})


def test_the_last_stopper_counts_and_an_earlier_live_one_keeps_it_live() -> None:
    ended = {
        "terminated": {
            "exitCode": 0,
            "startedAt": "2027-01-15T07:59:00Z",
            "finishedAt": "2027-01-15T07:59:02Z",
        }
    }
    objects = world()
    _add(objects, f"br-stop-{SESSION}-2", ended)
    found = read(objects)
    assert (found.stopper, found.stopper_exit, found.stopper_finished) == (
        "ended",
        0,
        FINISHED + 61,
    )
    objects[POD_PATH]["status"]["ephemeralContainerStatuses"][1]["state"] = {"running": {}}
    assert read(objects).stopper == "live"


@pytest.mark.parametrize(
    ("state", "resumed"),
    [
        ({"running": {"startedAt": STOPPED}}, True),
        ({}, True),
        ({"terminated": {"exitCode": 0, "finishedAt": "2027-01-15T07:58:05Z"}}, True),
        ({"terminated": {"exitCode": 0, "finishedAt": STOP_STARTED}}, True),  # the same second
        ({"terminated": {"exitCode": 0, "finishedAt": "bad"}}, True),
        ({"terminated": {"exitCode": 0, "finishedAt": "2027-01-15T07:57:00Z"}}, False),
    ],
)
def test_a_resume_after_the_stop_is_told(state: dict[str, Any], resumed: bool) -> None:
    objects = world()
    _add(objects, f"br-cont-{SESSION}-1", state)
    assert read(objects).resumed is resumed


@pytest.mark.parametrize(
    ("state", "found"),
    [
        ({"running": {"startedAt": STARTED}}, (False, False)),
        ({"running": {"startedAt": "2027-01-15T07:59:00Z"}}, (True, False)),
        # What nobody can tell is a doubt, never a restart (Lb11 review M-1).
        ({"running": {"startedAt": STOP_STARTED}}, (False, True)),  # the same second
        ({"running": {"startedAt": "bad"}}, (False, True)),
        ({"running": {}}, (False, True)),
        ({"waiting": {"reason": "CrashLoopBackOff"}}, (False, True)),
        ({"terminated": {"exitCode": 137}}, (False, True)),
        ({"terminated": {"finishedAt": STOP_STARTED}}, (False, True)),
        ({}, (False, True)),
        # An auxiliary container that ended before the stop.
        ({"terminated": {"exitCode": 0, "finishedAt": STARTED}}, (False, False)),
    ],
)
@pytest.mark.parametrize(
    ("spec", "status"),
    [
        ("containers", "containerStatuses"),
        ("initContainers", "initContainerStatuses"),  # a native sidecar goes on running
    ],
)
def test_a_container_that_started_after_the_stop_is_a_restart(
    spec: str, status: str, state: dict[str, Any], found: tuple[bool, bool]
) -> None:
    objects = world()
    running = {"name": "agent", "state": {"running": {"startedAt": STARTED}}}
    objects[POD_PATH]["spec"][spec] = [{"name": "agent"}, {"name": "aux"}][
        0 if spec == "containers" else 1 :
    ]
    objects[POD_PATH]["status"][status] = [{"name": "aux", "state": state}]
    if spec == "containers":
        objects[POD_PATH]["status"][status].append(running)
    answer = read(objects)
    assert (answer.restarted, answer.restart_unknown) == found


def test_a_container_without_a_status_or_a_stopper_without_a_start_is_a_doubt() -> None:
    objects = world()
    objects[POD_PATH]["status"]["containerStatuses"] = []
    found = read(objects)
    assert (found.restarted, found.restart_unknown) == (False, True)
    objects = world()
    del _stop(objects)["terminated"]["startedAt"]
    found = read(objects)
    assert (found.restarted, found.restart_unknown) == (False, True)


def test_the_stop_is_over_only_after_the_last_of_the_stoppers_ended() -> None:
    """The second one ended first: a scan is after the stop only after them all."""
    objects = world()
    first = _stop(objects)["terminated"]
    first["finishedAt"] = "2027-01-15T07:59:30Z"
    ended = {"exitCode": 0, "startedAt": STOP_STARTED, "finishedAt": STOPPED}
    _add(objects, f"br-stop-{SESSION}-2", {"terminated": ended})
    assert read(objects).stopper_finished == FINISHED + 89


# --- one fact that is missing does not take the others away (Lb11 security I2) -------------------


def _rs_gone(objects: dict[str, Any]) -> None:
    del objects[RS_PATH]


def _rs_recreated(objects: dict[str, Any]) -> None:
    objects[RS_PATH]["metadata"]["uid"] = OTHER_UID


def _too_many_pods(objects: dict[str, Any]) -> None:
    objects[PODS]["metadata"] = {"continue": "x"}


def _rs_without_match_labels(objects: dict[str, Any]) -> None:
    """Lb11 security m5: such a ReplicaSet took every other fact away."""
    expression = {"key": "app", "operator": "In", "values": ["agent"]}
    objects[RS_PATH]["spec"]["selector"] = {"matchExpressions": [expression]}


@pytest.mark.parametrize(
    "blind", [_rs_gone, _rs_recreated, _too_many_pods, _rs_without_match_labels]
)
def test_without_the_other_pods_the_targets_own_facts_are_still_read(blind: Any) -> None:
    objects = world()
    blind(objects)
    found = read(objects)
    assert (found.target, found.labelled, found.policy) == ("running", True, "in_place")
    assert (found.others, found.others_known) == (0, False)
    del objects[POLICY]
    assert read(objects).policy == "missing"
    del objects[POD_PATH]
    found = read(objects)
    assert (found.target, found.others_known) == ("gone", False)


def test_the_pod_made_again_is_counted_also_when_the_others_are_unknown() -> None:
    objects = world(NARROW)
    _rs_gone(objects)
    objects[POD_PATH] = pod(uid=OTHER_UID, label=None)
    found = read(objects, NARROW)
    assert (found.target, found.others, found.others_open, found.others_known) == (
        "recreated",
        1,
        1,
        False,
    )


def test_policies_or_hpas_that_do_not_fit_are_unread_and_the_rest_is_read() -> None:
    for more in ({"continue": "x"}, {"remainingItemCount": 3}):
        objects = world()
        objects[CALICO]["metadata"] = more
        objects[HPAS]["metadata"] = more
        found = read(objects)
        assert (found.target, found.policy) == ("running", "in_place")
        assert (found.earlier_known, found.hpa_pin) == (False, "unread")


# --- a policy evaluated before ours (ADR-016, amendment of 2026-12-19) ----------------------------

ALLOW = {"egress": [{"action": "Allow"}]}


def _earlier(**spec: Any) -> Reading:
    objects = world()
    item = {"metadata": {"name": "first"}, "spec": {"order": 5, **spec}}
    objects[CALICO]["items"].append(item)
    return read(objects)


@pytest.mark.parametrize(
    ("spec", "opens"),
    [
        (ALLOW, True),
        ({"ingress": [{"action": "Allow"}]}, True),
        ({"egress": [{"action": "Deny"}, {"action": "Pass"}]}, True),
        ({"egress": [{"action": "Deny"}, {"action": "Log"}], "ingress": []}, False),
        ({}, False),  # no rule: nothing of it lets anything through
        # Whatever cannot be read as a Deny or a Log lets something through.
        ({"egress": [{"action": "deny"}]}, True),
        ({"egress": [{}]}, True),
        ({"egress": ["Deny"]}, True),
        ({"egress": "Deny"}, True),
        ({"ingress": {"action": "Deny"}}, True),
    ],
)
def test_an_earlier_policy_that_only_denies_does_not_open(
    spec: dict[str, Any], opens: bool
) -> None:
    found = _earlier(selector="all()", **spec)
    assert (found.earlier, found.earlier_open, found.earlier_policies) == (
        1,
        int(opens),
        ("first",),
    )


@pytest.mark.parametrize(
    ("selector", "applies"),
    [
        (None, True),
        ("", True),
        ("all()", True),
        ("app == 'agent'", True),
        ("app == 'other'", False),
        ('app == "other"', False),
        ("app == 'agent' && pod-template-hash == 'ffff'", False),
        # Only an equality on a label the pod has proves that it does not apply.
        ("tier == 'other'", True),
        ("projectcalico.org/namespace == 'elsewhere'", True),
        ("app == 'other' || all()", True),
        ("app == 'other' && role == 'x' || all()", True),
        ("!(app == 'other')", True),
        ("app != 'agent'", True),
        ("app in {'other'}", True),
        ("app == 'x && y'", True),
        (7, True),
    ],
)
def test_an_earlier_policy_counts_unless_it_is_proved_not_to_apply(
    selector: Any, applies: bool
) -> None:
    spec = {} if selector is None else {"selector": selector}
    assert _earlier(**ALLOW, **spec).earlier_open == int(applies)


def test_an_earlier_policy_of_a_covered_replica_counts_too() -> None:
    objects = world()
    other = pod("agent-7d9f-zzzzz", OTHER_UID, label=None)
    other["metadata"]["labels"]["role"] = "spare"
    objects[POD_PATH]["metadata"]["labels"]["role"] = "main"
    objects[PODS] = {"items": [pod(), other]}
    spec = {"order": 5, "selector": "role == 'spare'", **ALLOW}
    objects[CALICO]["items"].append({"metadata": {"name": "first"}, "spec": spec})
    assert read(objects).earlier_open == 1


def test_the_policies_that_open_are_named_first_and_a_strange_order_counts() -> None:
    objects = world()
    for name in "abcdef":
        objects[CALICO]["items"].append(
            {"metadata": {"name": name}, "spec": {"order": 5, "egress": [{"action": "Deny"}]}}
        )
    strange = {"metadata": {"name": "z"}, "spec": {"order": "1", **ALLOW}}
    objects[CALICO]["items"].append(strange)
    found = read(objects)
    assert (found.earlier, found.earlier_open) == (7, 1)
    assert found.earlier_policies == ("z", "a", "b", "c", "d")


def test_the_sensor_is_the_last_running_one_of_the_session_with_its_own_uid() -> None:
    objects = world()
    _add(objects, f"br-sensor-{SESSION}-1", {"running": {}}, 61000)
    _add(objects, f"br-sensor-{SESSION}-2", {"running": {}}, 1000)  # a copied name
    _add(objects, "br-sensor-hs-ffffffffffffffff", {"running": {}}, 61000)
    assert read(objects).sensor == f"br-sensor-{SESSION}-1"
    for status in objects[POD_PATH]["status"]["ephemeralContainerStatuses"]:
        if status["name"].startswith("br-sensor-"):
            status["state"] = {"terminated": {"exitCode": 137}}
    assert read(objects).sensor is None


@pytest.mark.parametrize("paused", [False, None, "true"])
def test_a_deployment_that_is_not_paused_is_open(paused: Any) -> None:
    objects = world()
    objects[DEPLOY_PATH]["spec"] = {} if paused is None else {"paused": paused}
    assert read(objects).deployment_pin == "open"


def test_an_hpa_that_is_not_disabled_both_ways_is_open() -> None:
    objects = world()
    objects[HPAS]["items"][0]["spec"]["behavior"]["scaleUp"]["selectPolicy"] = "Max"
    assert read(objects).hpa_pin == "open"
    objects[HPAS]["items"][0]["spec"] = {}
    assert read(objects).hpa_pin == "open"


def test_pinned_objects_that_are_gone_or_recreated_are_gone() -> None:
    objects = world()
    objects[DEPLOY_PATH]["metadata"]["uid"] = OTHER_UID
    objects[HPAS]["items"][0]["metadata"]["uid"] = OTHER_UID
    found = read(objects)
    assert (found.deployment_pin, found.hpa_pin) == ("gone", "gone")
    del objects[DEPLOY_PATH]
    objects[HPAS] = {"items": []}
    found = read(objects)
    assert (found.deployment_pin, found.hpa_pin) == ("gone", "gone")


def test_a_pod_without_owners_has_no_other_pods_and_no_pins() -> None:
    objects = world(NARROW)
    objects[ROLE] = contain_role(
        session_id=SESSION, namespace=NS, scope=ContainScope(pod=POD), expires_at=int(NOW) + 600
    )
    objects[POD_PATH] = pod(owner=None)
    found = read(objects, NARROW)
    assert (found.others, found.deployment_pin, found.hpa_pin) == (0, None, None)


# --- what it cannot read whole is a refusal -----------------------------------------------------


@pytest.mark.parametrize("path", [POD_PATH, POLICY, CALICO, RS_PATH, PODS, DEPLOY_PATH, HPAS])
@pytest.mark.parametrize(
    ("error", "detail"),
    [
        (ApiError(403, "GET"), "api_error_403"),
        (ApiError(500, "GET"), "api_error_500"),
        (TransportError("down"), "api_unreachable"),
    ],
)
def test_a_read_that_fails_is_no_reading(path: str, error: Exception, detail: str) -> None:
    objects = world()
    objects[path] = error
    outcome, _ = ask(objects)
    assert (outcome.ok, outcome.detail, outcome.containment) == (False, detail, None)


@pytest.mark.parametrize("path", [POD_PATH, CALICO, PODS, RS_PATH, HPAS])
def test_an_answer_of_another_shape_is_no_reading(path: str) -> None:
    objects = world()
    objects[path] = {"items": "no", "metadata": []}
    outcome, _ = ask(objects)
    assert (outcome.ok, outcome.detail) == (False, "malformed_answer")


def test_readings_the_engine_gave_up_on_cannot_take_every_handler() -> None:
    """Lb11 review M-5: the engine stops waiting after 5 s and asks again, while an API that hangs
    keeps the granter's thread. Past the bound a reading is refused at once; a grant is not."""
    entered, leave = threading.Semaphore(0), threading.Event()

    class Hangs(SpyClient):
        def get(self, path: str, query: Any = None) -> dict[str, Any]:
            entered.release()
            leave.wait(10)
            return super().get(path, query)

    granter = Granter(Hangs(world()), K_GRANT, namespaces=frozenset({NS}), clock=lambda: NOW)
    found: list[Any] = []
    threads = [
        threading.Thread(target=lambda: found.append(granter.perform(envelope())), daemon=True)
        for _ in range(MAX_READINGS)
    ]
    for thread in threads:
        thread.start()
        assert entered.acquire(timeout=10)
    refused = granter.perform(envelope())
    assert (refused.ok, refused.detail, refused.containment) == (False, "readings_busy", None)
    leave.set()
    for thread in threads:
        thread.join(10)
    assert [o.detail for o in found] == ["read"] * MAX_READINGS
    assert granter.perform(envelope()).detail == "read"  # its place is free again


def test_without_the_contain_role_or_for_another_pod_there_is_no_reading() -> None:
    objects = world()
    del objects[ROLE]
    assert ask(objects)[0].detail == "no_contain_role"
    other = OrderTarget(kind="Pod", namespace=NS, name=POD.name, uid=OTHER_UID)
    assert ask(world(), target=other)[0].detail == "scope_changed"


def test_the_order_must_carry_the_form_and_no_other_grant_order_may() -> None:
    def order(action: str, isolation: OrderIsolation | None) -> None:
        new_order(
            kind=KIND_GRANT,
            session_id=SESSION,
            decision_id=None,
            action=action,
            target=TARGET,
            now=NOW,
            isolation=isolation,
        )

    order("check_containment", NARROW)
    for action, isolation in (
        ("check_containment", None),
        ("check_isolation", NARROW),
        ("revoke", WIDE),
    ):
        with pytest.raises(ValueError, match="malformed order"):
            order(action, isolation)


def test_the_reading_crosses_the_wire_whole_even_at_its_largest() -> None:
    """Granter, order server and the engine's client, with every name as long as the API allows."""
    long = [f"{i:08x}" + "x" * 240 for i in range(8)]
    objects = world()
    objects[PODS] = {
        "items": [pod(n, f"{i:08x}-1111-4222-8333-944455556666") for i, n in enumerate(long)]
    }
    objects[CALICO]["items"] += [{"metadata": {"name": n}, "spec": {"order": 1}} for n in long]
    granter = Granter(SpyClient(objects), K_GRANT, namespaces=frozenset({NS}), clock=lambda: NOW)
    server = make_order_server(granter, ("127.0.0.1", 0))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        sender = GrantSender(K_GRANT, url, clock=lambda: NOW)
        found, code = sender.read_containment(SESSION, TARGET, WIDE, wait_s=5.0)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
    assert code == "read" and found is not None
    assert (found.others, len(found.other_pods), found.earlier) == (8, MAX_NAMES, 8)
