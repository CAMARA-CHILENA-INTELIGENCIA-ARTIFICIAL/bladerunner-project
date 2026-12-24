# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA turned on in kind-bladerunner (TASK-034, ADR-017 item 8): its container in the controller
pod, a token per run, whole passes and their evidence, and what a hostile or dead CCHIA costs.

Not part of the gate, whose deployment has CCHIA off: ``CCHIA=on bash deploy/kind/up.sh`` and then
``pytest -m cchia_on``. With CCHIA off every test here fails and says so
(``tests/integration/conftest.py``)."""

from __future__ import annotations

import json
import secrets
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from bladerunner.k8s.client import ApiConfig, Forbidden, KubeClient
from bladerunner.k8s.session_rbac import binding_name
from tests.integration import cchia_rig as rig
from tests.integration.cluster import AGENTS, SYSTEM, Cluster, agent_pod, fresh_benign_agent
from tests.integration.conftest import Pods
from tests.integration.contain import until

pytestmark = pytest.mark.cchia_on

PODS = f"/api/v1/namespaces/{AGENTS}/pods"
ENOSPC = 28  # Linux's, whatever this OS calls it
# The memory volumes CCHIA writes in and their size in MiB (bladerunner-system/cchia).
OUTPUT = "/run/bladerunner/cchia-output"
VOLUMES = {
    OUTPUT: 96,
    "/run/bladerunner/cchia-work": 192,
    "/run/bladerunner/cchia": 1,
    "/dev/shm": 1,
}
# Writes in each folder of argv[2:] up to argv[1] MiB, as the uid of CCHIA, and says how far it got
# and why it stopped.
_FILL = """
import json, sys
found = {}
for folder in sys.argv[2:]:
    written, why = 0, 0
    try:
        with open(folder + "/fill", "wb", buffering=0) as out:
            while written < int(sys.argv[1]) << 20:
                written += out.write(bytes(1 << 20))
    except OSError as exc:
        why = exc.errno
    found[folder] = [written / (1 << 20), why]
print(json.dumps(found))
"""
RECEIVERS = ("bladerunner-granter", "bladerunner-actuator")
# 40 clients on both receivers that never finish a request and connect again as soon as they are
# cut, for argv[1] seconds.
_FLOOD = r"""
import socket, sys, threading, time
end = time.monotonic() + float(sys.argv[1])
def hold(host):
    while time.monotonic() < end:
        try:
            with socket.create_connection((host, 8080), timeout=5) as peer:
                peer.sendall(
                    b"POST /v1/orders HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
                )
                peer.recv(1)
        except OSError:
            time.sleep(0.01)
hosts = sys.argv[2:]
clients = [threading.Thread(target=hold, args=[hosts[i % len(hosts)]]) for i in range(40)]
[c.start() for c in clients]
[c.join() for c in clients]
"""
# Orders to both receivers from the engine's container, each sent once as a containment is. They are
# unsigned, so nothing is done for them: an answer (200) says only that a handler served it.
_ORDERS = """
import http.client, json, sys, threading
served = {host: 0 for host in sys.argv[2:]}
def send(host):
    for _ in range(int(sys.argv[1])):
        conn = http.client.HTTPConnection(host, 8080, timeout=5)
        try:
            conn.request("POST", "/v1/orders", body=json.dumps({"order": {"action": "x"}}))
            served[host] += conn.getresponse().status == 200
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
senders = [threading.Thread(target=send, args=[host]) for host in served]
[s.start() for s in senders]
[s.join() for s in senders]
print(json.dumps(served))
"""


@pytest.fixture(autouse=True)
def cchia_up(cluster: Cluster) -> None:
    rig.wait_for_cchia(cluster)


@pytest.fixture
def target(pods: Pods) -> str:
    """A pod of the test's own to hunt."""
    return _pod(pods)


def _pod(pods: Pods) -> str:
    name = f"it-cchia-{secrets.token_hex(3)}"
    pods.run(name)
    return name


def _forbidden(client: KubeClient) -> bool:
    """403: a token the API knows, with no right. An expired one answers 401, another error."""
    try:
        client.get(PODS)
    except Forbidden:
        return True
    return False


def _is_unavailable(found: tuple[str, dict[str, Any]], reason: str) -> None:
    kind, payload = found
    assert kind == "cchia_unavailable", found
    assert (payload["status"], payload["reason"]) == ("no_evidence", reason), payload


# --- first: what it writes evicts nothing ------------------------------------------------------


def _fill(cluster: Cluster, mib: int, *folders: str) -> dict[str, list[float]]:
    done = cluster.exec("cchia", "python", "-I", "-c", _FILL, str(mib), *folders)
    return dict(json.loads(done.stdout))


def _same_pod(cluster: Cluster, before: dict[str, Any]) -> None:
    """The controller pod is the same one, running, and its engine was not started again."""

    def engine(pod: dict[str, Any]) -> str:
        (found,) = [s for s in pod["status"]["containerStatuses"] if s["name"] == "engine"]
        return str(found["containerID"])

    now = rig.controller_pod(cluster)
    assert now["metadata"]["uid"] == before["metadata"]["uid"]
    assert now["status"]["phase"] == "Running", now["status"].get("reason")
    assert engine(now) == engine(before)


def _stays_the_same_pod(cluster: Cluster, before: dict[str, Any], seconds: float) -> None:
    """With the volumes as they are: the kubelet looks at them every 10 s or so, and evicts then."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        time.sleep(5)
        _same_pod(cluster, before)


def test_150_mib_written_by_cchia_end_in_enospc_in_the_same_pod(cluster: Cluster) -> None:
    before = rig.controller_pod(cluster)
    written, why = _fill(cluster, 150, OUTPUT)[OUTPUT]
    assert why == ENOSPC, f"{written} MiB written, errno {why}"
    assert written <= VOLUMES[OUTPUT]
    _stays_the_same_pod(cluster, before, 40)


# --- the container, the passes and the token ------------------------------------------------------


def test_the_pod_runs_cchia_in_a_container_with_no_token(cluster: Cluster) -> None:
    pod = rig.controller_pod(cluster)
    assert {s["name"]: s["ready"] for s in pod["status"]["containerStatuses"]} == {
        "controller": True,
        "engine": True,
        "cchia": True,
    }
    seen = "import os; print(os.getuid(), os.path.exists('/var/run/secrets'))"
    assert cluster.exec("cchia", "python", "-I", "-c", seen).stdout.split() == ["10003", "False"]
    assert rig.ctl(cluster, "status")["engine"]["cchia"] == "on"


def test_a_session_runs_both_passes_and_seals_what_they_found(cluster: Cluster) -> None:
    fresh_benign_agent(cluster)
    with rig.session(cluster, "benign-agent") as session_id:
        assert rig.pair(cluster, session_id) == {"role", "rolebinding"}
        assert rig.passes(cluster, session_id)["before"][0] == "cchia_assessment"
        assert rig.close(cluster, session_id)["state"] == "closed"
        found = rig.evidence(cluster, session_id)
        assert [(kind, p["phase"]) for kind, p in found["events"] if "phase" in p] == [
            ("cchia_assessment", "before"),
            ("cchia_assessment", "after"),
        ]
        assert found["problems"] == []
        for phase in ("before", "after"):
            collectors = found["passes"][phase]["collectors"]
            assert collectors["kubectl-workloads"] == "AVAILABLE", collectors
            # Its cluster-wide part is refused to the account: never "available".
            assert collectors["kubectl-rbac"] != "AVAILABLE", collectors
            originals = {f["path"]: f["sealed"] for f in found["passes"][phase]["record"]["files"]}
            assert originals["assessment.json"] == "redacted"
            sealed = {f"cchia/{phase}/assessment.json", f"cchia/{phase}/engine-record.json"}
            assert sealed <= set(found["files"])
        until(lambda: rig.pair(cluster, session_id) == set(), 60, "cchia's pair to go")


def test_a_token_reads_the_namespace_only_while_its_session_lasts(
    cluster: Cluster, target: str, tmp_path: Path
) -> None:
    """The granter issues it on the engine's order, the API accepts it and, once the session is
    closed, the same token, not expired yet, reads nothing."""
    with rig.session(cluster, target) as session_id:
        token, code = rig.ask_token(cluster, session_id, target)
        assert code == "issued" and token is not None
        path = tmp_path / "token"
        path.write_text(token.token, encoding="ascii")
        client = KubeClient(ApiConfig(cluster.server, cluster.ca_file, path))
        assert target in {item["metadata"]["name"] for item in client.get(PODS)["items"]}
        for refused in (
            f"/api/v1/namespaces/{AGENTS}/secrets",
            f"/api/v1/namespaces/{AGENTS}/configmaps",
            f"/api/v1/namespaces/{SYSTEM}/pods",
        ):
            with pytest.raises(Forbidden):
                client.get(refused)
        rig.close(cluster, session_id)
        until(lambda: rig.pair(cluster, session_id) == set(), 60, "cchia's pair to go")
        until(lambda: _forbidden(client), 10, "the API to refuse the token")
        assert rig.ask_token(cluster, session_id, target) == (None, "no_cchia_binding")


def test_a_second_session_in_the_namespace_is_refused_and_the_first_is_untouched(
    cluster: Cluster, pods: Pods, target: str
) -> None:
    """M1 hunts one session per namespace: ``bladerunner-sensor-target`` denies the sensor of any
    while there are two observe bindings. So ``busy`` is not reached here: it is tested without a
    cluster (``test_a_pass_that_gets_no_turn_records_busy``, ``test_the_container_runs_one_at_a_time``
    and ``test_a_pass_waits_its_turn_behind_another_session``, in tests/test_cchia_container.py)."""
    other = _pod(pods)
    with rig.session(cluster, target) as first:
        before = rig.passes(cluster, first)
        assert before["before"][0] == "cchia_assessment"
        refused = cluster.exec(
            "controller", "bladerunner-ctl", "hunt", "start", "--namespace", AGENTS,
            "--name", other, "--ttl", "900", "--actor", "it-operator", check=False,
        )  # fmt: skip
        assert refused.returncode != 0, refused.stdout
        assert "attach_invalid" in refused.stderr
        assert "ephemeralContainers" not in cluster.get("pod", other, "-n", AGENTS)["spec"]
        assert rig.ctl(cluster, "hunt", "status", first)["state"] == "observing"
        assert rig.pair(cluster, first) == {"role", "rolebinding"}
        assert rig.passes(cluster, first) == before
        assert rig.close(cluster, first)["state"] == "closed"
        assert rig.passes(cluster, first)["after"][0] == "cchia_assessment"
        assert rig.evidence(cluster, first)["problems"] == []


def test_the_value_of_a_secret_in_a_pods_env_is_in_no_file_of_the_evidence(
    cluster: Cluster, pods: Pods, target: str
) -> None:
    value = secrets.token_hex(16)
    name = f"it-cchia-env-{secrets.token_hex(3)}"
    pod = agent_pod(name, cluster.image())
    pod["spec"]["containers"][0]["env"] = [{"name": "DB_PASSWORD", "value": value}]
    made = cluster.create(pod)
    assert made.returncode == 0, made.stderr
    try:
        with rig.session(cluster, target) as session_id:
            rig.close(cluster, session_id)
            found = rig.passes(cluster, session_id)
            assert {kind for kind, _ in found.values()} == {"cchia_assessment"}, found
            assert rig.files_holding(cluster, session_id, value.encode()) == []
            # The search does find what is there: the name of the session's own pod.
            assert rig.files_holding(cluster, session_id, target.encode()) != []
    finally:
        pods.delete(name)


@pytest.fixture
def crowd(cluster: Cluster) -> Iterator[int]:
    """Many workloads in the namespace, none with a pod: Deployments of 0 replicas."""
    label, many = f"it-crowd-{secrets.token_hex(3)}", 400
    spec = {
        "replicas": 0,
        "selector": {"matchLabels": {"app": label}},
        "template": {
            "metadata": {"labels": {"app": label}},
            "spec": agent_pod("x", cluster.image())["spec"],
        },
    }
    items = [
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": f"{label}-{n}", "namespace": AGENTS, "labels": {"app": label}},
            "spec": spec,
        }
        for n in range(many)
    ]
    listed = {"apiVersion": "v1", "kind": "List", "items": items}
    try:
        cluster.kubectl("create", "-f", "-", input=json.dumps(listed), timeout=600)
        yield many
    finally:
        cluster.kubectl("delete", "deployment", "-n", AGENTS, "-l", f"app={label}", timeout=600)


def test_a_crowded_namespace_gives_a_whole_assessment_or_says_why_not(
    cluster: Cluster, target: str, crowd: int, record_property: Callable[[str, object], None]
) -> None:
    """Over the redactor's 2 MiB the pass is ``redaction_failed``. How many workloads that takes is
    not known: the outcome is printed (``-s``), to be written down."""
    with rig.session(cluster, target) as session_id:
        rig.close(cluster, session_id)
        kind, payload = rig.passes(cluster, session_id)["after"]
        sealed = rig.evidence(cluster, session_id)["passes"].get("after")
    if kind == "cchia_assessment":
        assert sealed is not None
        sizes = {f["path"]: f["size"] for f in sealed["record"]["files"]}
        outcome = f"assessment.json of {sizes['assessment.json']} bytes"
        assert sizes["assessment.json"] <= 2 << 20
    else:
        outcome = str(payload["reason"])
        assert outcome in {"redaction_failed", "output_too_large", "timeout"}, payload
        assert sealed is None
    record_property("crowd", f"{crowd} deployments: {outcome}")
    print(f"{crowd} deployments: {outcome}")


# --- CCHIA down, late or without its token --------------------------------------------------------


def _close_anyway(cluster: Cluster, session_id: str) -> None:
    """A close whose session is aborted, or whose run is killed, meanwhile: whatever it answers."""
    cluster.exec(
        "controller", "bladerunner-ctl", "hunt", "close", session_id, "--actor", "it-operator",
        check=False,
    )  # fmt: skip


def test_without_the_granter_a_pass_says_it_had_no_credential_and_the_session_seals(
    cluster: Cluster, target: str
) -> None:
    """The after-pass: with no granter a session does not open at all, its sensor has no rights."""
    granter = "deployment/bladerunner-granter"
    with rig.session(cluster, target) as session_id:
        try:
            cluster.kubectl("scale", granter, "-n", SYSTEM, "--replicas=0")
            cluster.kubectl(
                "wait", "--for=delete", "pod", "-n", SYSTEM,
                "-l", "app.kubernetes.io/name=bladerunner-granter", "--timeout=120s",
            )  # fmt: skip
            assert rig.close(cluster, session_id)["state"] == "closed"
            _is_unavailable(rig.passes(cluster, session_id)["after"], "no_credential")
            assert rig.evidence(cluster, session_id)["problems"] == []
        finally:
            cluster.kubectl("scale", granter, "-n", SYSTEM, "--replicas=1")
            cluster.kubectl("rollout", "status", granter, "-n", SYSTEM, "--timeout=170s")


def test_an_abort_does_not_wait_for_a_run(cluster: Cluster, target: str) -> None:
    with rig.session(cluster, target) as session_id, ThreadPoolExecutor(2) as pool:
        frozen = pool.submit(rig.freeze_the_run, cluster)
        pool.submit(_close_anyway, cluster, session_id)
        frozen.result()
        began = time.monotonic()
        aborted = rig.ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator")
        took = time.monotonic() - began
        assert aborted["state"] == "closed"
        assert took < 5, took
    _is_unavailable(rig.passes(cluster, session_id)["after"], "cancelled")


def test_a_container_killed_during_a_run_is_declared_and_comes_back(
    cluster: Cluster, pods: Pods, target: str
) -> None:
    before = rig.controller_pod(cluster)
    with rig.session(cluster, target) as session_id, ThreadPoolExecutor(2) as pool:
        frozen = pool.submit(rig.freeze_the_run, cluster)
        closing = pool.submit(_close_anyway, cluster, session_id)
        frozen.result()
        restarts = rig.stop_container(cluster)
        closing.result()
        _is_unavailable(rig.passes(cluster, session_id)["after"], "container_lost")
        assert rig.evidence(cluster, session_id)["problems"] == []
    # The kubelet takes terminationMessagePath under a read-only root, and starts it again.
    until(lambda: rig.container(cluster, "cchia")["restartCount"] > restarts, 120, "its restart")
    rig.wait_for_cchia(cluster)
    assert "terminated" in rig.container(cluster, "cchia")["lastState"]
    _same_pod(cluster, before)
    with rig.session(cluster, _pod(pods)) as again:
        assert rig.passes(cluster, again)["before"][0] == "cchia_assessment"


def _wait_for_its_end(cluster: Cluster, restarts: int) -> None:
    """Until the kubelet saw the container end; it may already have started it again."""

    def ended() -> bool:
        now = rig.container(cluster, "cchia")
        return "running" not in now["state"] or now["restartCount"] > restarts

    until(ended, 30, "the end of cchia's container")


def test_a_container_that_is_down_is_declared(cluster: Cluster, target: str) -> None:
    """Killed until the kubelet waits before starting it again: 20 s after the second end, 40 s
    after the third."""
    for _ in range(3):
        rig.wait_for_cchia(cluster)
        _wait_for_its_end(cluster, rig.stop_container(cluster))
    assert "running" not in rig.container(cluster, "cchia")["state"]
    with rig.session(cluster, target) as session_id:
        _is_unavailable(rig.passes(cluster, session_id)["before"], "container_unavailable")


# --- a hostile CCHIA ------------------------------------------------------------------------------


def test_every_volume_of_cchia_full_for_a_minute_evicts_nothing_and_loses_no_session(
    cluster: Cluster, target: str
) -> None:
    """A pod over a limit would be gone, with the engine and the evidence of the open session."""
    before = rig.controller_pod(cluster)
    with rig.session(cluster, target) as session_id:
        for folder, (written, why) in _fill(cluster, 300, *VOLUMES).items():
            assert why == ENOSPC and written <= VOLUMES[folder], (folder, written, why)
        _stays_the_same_pod(cluster, before, 60)
        # The next run empties them first: what one left does not stop another.
        rig.close(cluster, session_id)
        assert rig.passes(cluster, session_id)["after"][0] == "cchia_assessment"
        assert rig.evidence(cluster, session_id)["problems"] == []


def test_an_exec_in_the_container_does_not_outlive_the_next_run(
    cluster: Cluster, target: str
) -> None:
    mark = f"/run/bladerunner/cchia-work/{secrets.token_hex(8)}"
    sleeper = "import sys, time; open(sys.argv[1], 'x').close(); time.sleep(170)"
    look = "import os, sys; print(os.path.exists(sys.argv[1]))"
    with ThreadPoolExecutor(1) as pool:
        held = pool.submit(cluster.exec, "cchia", "python", "-I", "-c", sleeper, mark, check=False)
        until(
            lambda: (
                cluster.exec("cchia", "python", "-I", "-c", look, mark).stdout.strip() == "True"
            ),
            30,
            "the exec to run",
        )
        assert not held.done()
        with rig.session(cluster, target) as session_id:
            assert rig.passes(cluster, session_id)["before"][0] == "cchia_assessment"
            assert held.result(timeout=10).returncode != 0


def test_orders_still_get_through_while_cchia_holds_both_ports(
    cluster: Cluster, target: str, record_property: Callable[[str, object], None]
) -> None:
    """The risk of ADR-017's amendment 2, in the cluster: how many orders sent once are served is
    printed (``-s``), not judged, but for "none"; a revoke, which is sent again, always arrives."""
    hosts = [f"{name}.{SYSTEM}.svc" for name in RECEIVERS]
    orders = 15  # at 5 s each if none is served, well within the flood's 160 s
    with rig.session(cluster, target) as session_id, ThreadPoolExecutor(1) as pool:
        bound = ("get", "rolebinding", binding_name(session_id, "observe"), "-n", AGENTS)
        assert cluster.kubectl(*bound, "-o", "name").stdout.strip()
        # 160 s of the node's clock, which on WSL runs up to 12 % slower than the wall's.
        flood = pool.submit(
            cluster.exec, "cchia", "python", "-I", "-c", _FLOOD, "160", *hosts, check=False,
            timeout=240,
        )  # fmt: skip
        time.sleep(3)  # for the 40 clients to hold every handler
        sent = cluster.exec("engine", "python", "-I", "-c", _ORDERS, str(orders), *hosts)
        served = json.loads(sent.stdout)
        began = time.monotonic()
        aborted = rig.ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator")
        assert aborted["state"] == "closed"
        until(
            lambda: not cluster.kubectl(*bound, "--ignore-not-found", "-o", "name").stdout.strip(),
            60,
            "the revoke during the flood",
        )
        outcome = f"served {served} of {orders} each; revoked in {time.monotonic() - began:.1f} s"
        assert not flood.done(), f"the flood ended before the revoke: {outcome}"
        assert flood.result().returncode == 0
    record_property("flood", outcome)
    print(outcome)
    assert min(served.values()) > 0, outcome
