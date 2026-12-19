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
from bladerunner.k8s.granter import GRANT_ACTIONS, Granter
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
        earlier=0,
        earlier_policies=(),
        shared=True,
        sensor=f"br-sensor-{SESSION}",
        stopper="ended",
        stopper_exit=7,
        stopper_finished=FINISHED,
        resumed=False,
        restarts=0,
        restarted=False,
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
    ("state", "restarted"),
    [
        ({"running": {"startedAt": STARTED}}, False),
        ({"running": {"startedAt": STOP_STARTED}}, True),  # the same second: a doubt
        ({"running": {"startedAt": "2027-01-15T07:59:00Z"}}, True),
        ({"running": {"startedAt": "bad"}}, True),
        ({"running": {}}, True),
        ({"waiting": {"reason": "CrashLoopBackOff"}}, True),
        ({"terminated": {"exitCode": 137}}, True),
    ],
)
def test_a_container_that_started_after_the_stop_is_a_restart(
    state: dict[str, Any], restarted: bool
) -> None:
    objects = world()
    objects[POD_PATH]["status"]["containerStatuses"][0].update(state=state, restartCount=3)
    found = read(objects)
    assert (found.restarted, found.restarts) == (restarted, 3)


@pytest.mark.parametrize("count", ["1", -1, None, True, 2**40])
def test_a_restart_count_of_another_shape_is_malformed(count: Any) -> None:
    objects = world()
    objects[POD_PATH]["status"]["containerStatuses"][0]["restartCount"] = count
    outcome, _ = ask(objects)
    assert (outcome.ok, outcome.detail, outcome.containment) == (False, "malformed_answer", None)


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


@pytest.mark.parametrize("path", [CALICO, PODS, HPAS])
@pytest.mark.parametrize(
    "more", [{"continue": "x"}, {"remainingItemCount": 3}], ids=["continue", "remaining"]
)
def test_a_list_that_does_not_fit_is_no_reading(path: str, more: dict[str, Any]) -> None:
    objects = world()
    objects[path]["metadata"] = more
    outcome, _ = ask(objects)
    assert (outcome.ok, outcome.detail) == (False, "list_too_long")


@pytest.mark.parametrize("path", [POD_PATH, CALICO, PODS, RS_PATH, HPAS])
def test_an_answer_of_another_shape_is_no_reading(path: str) -> None:
    objects = world()
    objects[path] = {"items": "no", "metadata": []}
    outcome, _ = ask(objects)
    assert (outcome.ok, outcome.detail) == (False, "malformed_answer")


def test_a_replicaset_that_is_gone_is_no_reading() -> None:
    """Without it nobody knows which pods would replace the target."""
    objects = world()
    del objects[RS_PATH]
    outcome, _ = ask(objects)
    assert (outcome.ok, outcome.detail) == (False, "scope_changed")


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
