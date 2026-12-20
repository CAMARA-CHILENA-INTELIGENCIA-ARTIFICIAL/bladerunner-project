# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""K10 and K11 (TASK-016) on kind-bladerunner: the signed release of a containment
(``release_containment``, ADR-016 item 9) with the deployed granter, actuator and admission.

The engine runs here, as in ``test_rungs_kind``, with the cluster's keys. Each release goes
through the operator's own commands (``session.release_request``, ``session.release``) and a real
signature over the bytes they give, checked by the product's verifier against a copy of
``policies/`` whose signers are the test's.

* K10: a suspended and isolated agent of a Deployment with an HPA runs again, reaches its peer
  again, and finds its Deployment and its HPA as they were; then a second containment of the same
  session is released too.
* K11: a release that stops half way says which steps were done, does not open what it did not
  reach, refuses the signature it already spent, and converges with a new one; and one whose pod
  was replaced releases the rest.

And what a compromised controller has: no key, so no order; no right of its own on any of it."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bladerunner.approval import sshsig
from bladerunner.controller.wire import RequestRefused
from bladerunner.engine.operator import Operations, operator_handlers
from bladerunner.engine.sessions import RECHECK_PERIOD_S
from bladerunner.hunt.session import HuntSession
from bladerunner.k8s.session_rbac import isolation_name
from bladerunner.policy.capability import (
    KIND_ACT,
    NARROW,
    SUSPEND_ORDER_TTL_S,
    OrderIsolation,
    OrderKey,
    OrderObject,
    OrderRelease,
    OrderScope,
    OrderTarget,
    new_order,
    sign_order,
)
from bladerunner.policy.remote import RemoteReleaser
from tests.integration.cluster import AGENTS, SYSTEM, Cluster
from tests.integration.contain import CALICO_POLICIES, MASTERS, can_i, until
from tests.integration.test_rungs_kind import (
    PROBE,
    QUARANTINE,
    Hunt,
    Scene,
    _deployment,
    _hpa,
    _reaching,
    _restarts,
    _running,
    _states,
    _working,
    scene,
    urls,
)
from tests.integration.test_verify_kind import _sensed
from tests.test_policy_engine import signed_policy

pytestmark = pytest.mark.integration

__all__ = ["scene", "urls"]  # fixtures

SIGNER = "carol@security"
CONTROLLER = f"system:serviceaccount:{SYSTEM}:bladerunner-controller"


class Desk:
    """The operator's commands on the test's engine, with the security signer's key."""

    def __init__(self, hunt: Hunt, key: Path) -> None:
        self.hunt = hunt
        self._key = key
        operations = Operations(hunt.sessions, run=lambda job: job())
        self._handlers = operator_handlers(operations)

    def call(self, command: str, **args: object) -> Any:
        return self._handlers[command](args)

    def request(self, session_id: str) -> str:
        asked = self.call("session.release_request", session_id=session_id, actor="carol")
        return str(asked["request"])

    def release(self, session_id: str, request: str) -> dict[str, Any]:
        """Send the signed bytes; how the release stands once its steps ran."""
        signature = sshsig.sign(request.encode("ascii"), self._key).decode("ascii")
        self.call(
            "session.release",
            session_id=session_id,
            actor="carol",
            request=request,
            signatures=[signature],
        )
        found = self.call("session.status", session_id=session_id)["release"]
        print(f"release on kind: {found['state']}, {[s['code'] for s in found['steps']]}")
        return dict(found)


def _desk(
    cluster: Cluster,
    urls: tuple[str, str],
    tmp_path: Path,
    approval_keys: dict[str, Path],
    *,
    checked: bool = False,
) -> Iterator[Desk]:
    k_act = OrderKey(cluster.secret("bladerunner-k-act", "k_act").rstrip(b"\r\n"))
    policy = signed_policy(tmp_path, approval_keys)
    hunt = Hunt(
        cluster, policy, tmp_path / "e", k_act, *urls, suspend=True, checked=checked, release=True
    )
    try:
        yield Desk(hunt, approval_keys[SIGNER])
    finally:
        hunt.stop()


@pytest.fixture
def desk(
    cluster: Cluster, urls: tuple[str, str], tmp_path: Path, approval_keys: dict[str, Path]
) -> Iterator[Desk]:
    yield from _desk(cluster, urls, tmp_path, approval_keys)


@pytest.fixture
def checked_desk(
    cluster: Cluster, urls: tuple[str, str], tmp_path: Path, approval_keys: dict[str, Path]
) -> Iterator[Desk]:
    """With the deployed checker, which also looks again at what was released."""
    yield from _desk(cluster, urls, tmp_path, approval_keys, checked=True)


def _hunted(cluster: Cluster, desk: Desk, scene: Scene) -> tuple[HuntSession, str, dict[str, Any]]:
    """A Deployment with an HPA whose one pod probes the peer, under a promoted session."""
    name = f"it-rk-rel-{secrets.token_hex(3)}"
    scene.names.append(name)
    workload = _deployment(
        name, cluster.image(), scene.peer_ip, replicas=1, evict=False, share=True, script=PROBE
    )
    for obj in (workload, _hpa(name, 1)):
        done = cluster.create(obj)
        assert done.returncode == 0, done.stderr
    (pod,) = _running(cluster, name, 1)
    until(_working(cluster, pod["metadata"]["name"]), 60, "the probe to reach its peer")
    return desk.hunt.promoted(str(pod["metadata"]["name"]), scene.sessions), name, pod


def _contained(
    cluster: Cluster, desk: Desk, scene: Scene
) -> tuple[HuntSession, str, dict[str, Any]]:
    """The same, suspended and isolated."""
    session, name, pod = _hunted(cluster, desk, scene)
    _contain(desk, session, pod)
    return session, name, pod


def _contain(desk: Desk, session: HuntSession, pod: dict[str, Any]) -> None:
    metadata = pod["metadata"]
    result, verified = desk.hunt.suspend(session, metadata["name"], metadata["uid"])
    assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
    assert {"deployment_pinned", "hpa_pinned", "signal_sent"} <= set(result.notes), result.notes
    assert verified.held
    engine = desk.hunt.sessions.engine(session.info.session_id)
    assert engine is not None
    engine.continue_hunt(desk.hunt.decision)


def _steps(found: dict[str, Any]) -> list[tuple[str, bool]]:
    return [(step["code"], step["done"]) for step in found["steps"]]


def _as_it_was(cluster: Cluster, name: str, session_id: str) -> None:
    """Nothing of the containment is left on the workload."""
    key = f"bladerunner.io/pin-{session_id}"
    deployment = cluster.get("deployment", name, "-n", AGENTS)
    assert deployment["spec"].get("paused", False) is False
    assert key not in deployment["metadata"].get("annotations", {})
    hpa = cluster.get("hpa", name, "-n", AGENTS)
    assert "behavior" not in hpa["spec"], hpa["spec"]
    assert key not in hpa["metadata"].get("annotations", {})
    assert not _policy_there(cluster, session_id)


def _policy_there(cluster: Cluster, session_id: str) -> bool:
    done = cluster.kubectl(
        "get", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS, check=False
    )
    return done.returncode == 0


def _labels(cluster: Cluster, pod: str) -> dict[str, str]:
    return dict(cluster.get("pod", pod, "-n", AGENTS)["metadata"].get("labels", {}))


def _now() -> float:
    return datetime.now(timezone.utc).timestamp()


def _events(desk: Desk, session_id: str, kind: str) -> list[dict[str, Any]]:
    return [dict(e["payload"]) for e in desk.hunt.events(session_id) if e.get("type") == kind]


# --- K10 ------------------------------------------------------------------------------------------


def test_a_signed_release_gives_the_agent_back_as_it_was(
    cluster: Cluster, checked_desk: Desk, scene: Scene
) -> None:
    """Twice in one session, with its real sensor: the sensor sees the agent run after each."""
    session, name, pod = _hunted(cluster, checked_desk, scene)
    with _sensed(cluster, checked_desk.hunt, session):
        for attempt in (1, 2):
            _contain(checked_desk, session, pod)
            assert set(_states(cluster, pod["metadata"]["name"])) == {"T"}
            _released(cluster, checked_desk, scene, session.info.session_id, name, pod, attempt)


def _released(
    cluster: Cluster,
    desk: Desk,
    scene: Scene,
    session_id: str,
    name: str,
    pod: dict[str, Any],
    attempt: int,
) -> None:
    target = str(pod["metadata"]["name"])
    looks = len(_events(desk, session_id, "release_rechecked"))
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "released", found
    assert _steps(found) == [
        ("resume_unverified", True),
        ("isolation_policy_released", True),
        ("quarantine_label_released", True),
        ("deployment_released", True),
        ("hpa_released", True),
    ]
    assert "resume_sent" in found["notes"]
    at = _now()
    _as_it_was(cluster, name, session_id)
    assert QUARANTINE not in _labels(cluster, target)
    states = _states(cluster, target)
    assert states and "T" not in states, states
    until(_reaching(cluster, scene, target, at), 60, "the agent to reach its peer again")
    live = cluster.get("pod", target, "-n", AGENTS)
    assert live["metadata"]["uid"] == pod["metadata"]["uid"]
    assert _restarts(cluster, target) == 0
    names = [str(c["name"]) for c in live["spec"]["ephemeralContainers"]]
    assert [n for n in names if n.startswith(("br-stop-", "br-cont-"))] == [
        f"br-{verb}-{session_id}-{n}" for n in range(1, attempt + 1) for verb in ("stop", "cont")
    ]
    with pytest.raises(RequestRefused, match="nothing_applied"):
        desk.request(session_id)

    def seen() -> bool:
        said = _events(desk, session_id, "release_rechecked")[looks:]
        return any(event["resume"] == "seen" for event in said)

    until(seen, 4 * RECHECK_PERIOD_S, "the sensor to see the agent run")
    last = _events(desk, session_id, "release_rechecked")[-1]
    print(f"after the release: {last}")
    assert (last["stopper"], last["in_place"], last["target"]) == ("none", [], "running")


# --- K11 ------------------------------------------------------------------------------------------


def test_a_release_that_stops_half_way_converges_with_a_new_signature(
    cluster: Cluster, desk: Desk, scene: Scene
) -> None:
    session, name, pod = _contained(cluster, desk, scene)
    session_id, target = session.info.session_id, str(pod["metadata"]["name"])
    # A cluster administrator changed the policy under the session's name.
    original = cluster.get(CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS)["spec"]
    _patch_policy(cluster, session_id, {"order": 11})
    request = desk.request(session_id)
    found = desk.release(session_id, request)
    assert found["state"] == "partial"
    assert _steps(found) == [("resume_unverified", True), ("isolation_policy_differs", False)]
    assert _policy_there(cluster, session_id)  # what it did not reach is as it was
    assert _labels(cluster, target)[QUARANTINE] == session_id
    assert cluster.get("deployment", name, "-n", AGENTS)["spec"]["paused"] is True
    with pytest.raises(RequestRefused, match="release_rejected"):
        desk.release(session_id, request)
    _patch_policy(cluster, session_id, {"order": original["order"]})
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "released", found
    assert _steps(found)[0] == ("resume_not_needed", True)  # no second signal
    _as_it_was(cluster, name, session_id)
    assert QUARANTINE not in _labels(cluster, target)


def _patch_policy(cluster: Cluster, session_id: str, spec: dict[str, Any]) -> None:
    cluster.kubectl(
        "patch", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS, "--type=merge", *MASTERS,
        "-p", json.dumps({"spec": spec}),
    )  # fmt: skip


def test_a_release_after_the_pod_was_replaced_releases_the_rest(
    cluster: Cluster, desk: Desk, scene: Scene
) -> None:
    session, name, pod = _contained(cluster, desk, scene)
    session_id, target = session.info.session_id, str(pod["metadata"]["name"])
    cluster.kubectl(
        "delete", "pod", target, "-n", AGENTS, "--grace-period=0", "--force", "--wait=true"
    )
    until(lambda: _gone(cluster, target), 60, "the contained pod to go")
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "released", found
    assert _steps(found) == [
        ("resume_not_applicable", True),
        ("isolation_policy_released", True),
        ("quarantine_label_not_applicable", True),
        ("deployment_released", True),
        ("hpa_released", True),
    ]
    _as_it_was(cluster, name, session_id)
    (replacement,) = _running(cluster, name, 1)
    until(
        _reaching(cluster, scene, str(replacement["metadata"]["name"]), _now()),
        60,
        "the replacement to reach the peer",
    )


def test_an_exhausted_resume_budget_opens_nothing_and_the_runbook_ends_it(
    cluster: Cluster, desk: Desk, scene: Scene
) -> None:
    """Three resume containers of the session that failed: no fourth is attached, the network
    stays closed on an agent still stopped, and once a person deletes the pod, as the runbook
    says, a new signature releases the rest."""
    session, name, pod = _contained(cluster, desk, scene)
    session_id, target = session.info.session_id, str(pod["metadata"]["name"])
    (stop,) = (
        c
        for c in cluster.get("pod", target, "-n", AGENTS)["spec"]["ephemeralContainers"]
        if c["name"] == f"br-stop-{session_id}-1"
    )
    spent = [f"br-cont-{session_id}-{n}" for n in (1, 2, 3)]
    broken = {k: v for k, v in stop.items() if k != "args"} | {
        "image": cluster.image(),
        "command": ["python", "-c", "raise SystemExit(3)"],
    }
    patch = {"spec": {"ephemeralContainers": [{**broken, "name": each} for each in spent]}}
    cluster.kubectl(
        "patch", "pod", target, "-n", AGENTS, "--subresource=ephemeralcontainers", *MASTERS,
        "-p", json.dumps(patch),
    )  # fmt: skip

    states: dict[str, Any] = {}

    def ended() -> bool:
        status = cluster.get("pod", target, "-n", AGENTS)["status"]
        found = status.get("ephemeralContainerStatuses", [])
        states.update({s["name"]: s["state"] for s in found})
        return all("terminated" in states.get(each, {}) for each in spent)

    try:
        until(ended, 60, "the three resume containers to fail")
    finally:
        print(f"resume containers: { {each: states.get(each) for each in spent} }")
    assert {states[each]["terminated"]["exitCode"] for each in spent} == {3}
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "partial"
    assert _steps(found) == [("release_cont_budget_exhausted", False)]
    assert set(_states(cluster, target)) == {"T"}
    assert _policy_there(cluster, session_id)
    assert _labels(cluster, target)[QUARANTINE] == session_id
    cluster.kubectl("delete", "pod", target, "-n", AGENTS, "--grace-period=0", "--force")
    until(lambda: _gone(cluster, target), 60, "the contained pod to go")
    found = desk.release(session_id, desk.request(session_id))
    assert found["state"] == "released", found
    assert _steps(found)[0] == ("resume_not_applicable", True)
    _as_it_was(cluster, name, session_id)


def _gone(cluster: Cluster, pod: str) -> bool:
    return cluster.kubectl("get", "pod", pod, "-n", AGENTS, check=False).returncode != 0


# --- a compromised controller ---------------------------------------------------------------------


def test_the_controller_has_neither_the_key_nor_the_rights_to_release(
    cluster: Cluster, desk: Desk, scene: Scene, urls: tuple[str, str]
) -> None:
    """It may relay and send what it likes: the actuator takes orders signed with ``K_act``, which
    only the engine holds, and the controller's own account may write none of what holds."""
    session, name, pod = _contained(cluster, desk, scene)
    session_id, metadata = session.info.session_id, pod["metadata"]
    scope = desk.hunt.grants.contain_scope(session_id)
    assert scope is not None

    def part(key: str) -> OrderObject:
        named = scope[key]
        assert isinstance(named, dict)
        return OrderObject(str(named["name"]), str(named["uid"]))

    forged = new_order(
        kind=KIND_ACT,
        session_id=session_id,
        decision_id="dc-99",
        action="release_containment",
        target=OrderTarget("Pod", AGENTS, metadata["name"], metadata["uid"]),
        now=time.time(),
        ttl_s=SUSPEND_ORDER_TTL_S,
        scope=OrderScope(part("pod"), part("replicaset"), part("deployment"), part("hpa")),
        isolation=OrderIsolation(NARROW),
        release=OrderRelease(True, "deployment_prior_unpaused", "hpa_prior_no_behavior"),
    )
    envelope = sign_order(OrderKey(b"x" * 32), forged)
    assert RemoteReleaser(urls[1]).release(envelope) == (False, "bad_mac", ())
    for request in ("{}", desk.request(session_id).replace('"rung":0', '"rung":1')):
        with pytest.raises(RequestRefused, match="release_rejected"):
            desk.release(session_id, request)
    for verb, what in (
        ("delete", f"{CALICO_POLICIES}/{isolation_name(session_id)}"),
        ("patch", f"pods/{metadata['name']}"),
        ("patch", f"deployments.apps/{name}"),
        ("patch", f"horizontalpodautoscalers.autoscaling/{name}"),
    ):
        assert not can_i(cluster, CONTROLLER, verb, what), (verb, what)
    assert _policy_there(cluster, session_id)
    assert _labels(cluster, metadata["name"])[QUARANTINE] == session_id
    assert set(_states(cluster, metadata["name"])) == {"T"}
