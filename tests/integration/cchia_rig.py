# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Helpers of the kind tests of CCHIA in the deployment (TASK-034, ADR-017): the state each group
of tests needs, the evidence of a deployed session read inside the engine's container, and what
the node does to CCHIA's container."""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from bladerunner.k8s.session_rbac import binding_name, role_name
from bladerunner.policy.capability import KIND_GRANT, OrderKey, OrderTarget, new_order, sign_order
from bladerunner.policy.cchia_token import CchiaToken, open_token
from bladerunner.policy.remote import post_token_envelope
from tests.integration.cluster import AGENTS, SYSTEM, Cluster, cchia_is_on
from tests.integration.contain import on_node, until

ACCOUNT = "bladerunner-cchia"
TOKEN_RIGHT = "bladerunner-granter-cchia-token"
EVIDENCE = "/var/lib/bladerunner/evidence"
TURN_ON = "CCHIA=on bash deploy/kind/up.sh"
TURN_OFF = "bash deploy/kind/up.sh"
# The process of a run, as the node sees it. The brackets keep the search from finding itself.
_RUN = "/opt/cchia/scripts/[c]chia.py"

_READ = """
import json, sys
from pathlib import Path
from bladerunner.hunt.evidence import timeline, verify_evidence
folder = Path(sys.argv[1]) / sys.argv[2]
found = {"events": [], "files": [], "passes": {}, "problems": None}
for event in timeline(folder, source="session"):
    if event["type"].startswith("cchia"):
        found["events"].append([event["type"], event["payload"]])
for phase in ("before", "after"):
    sealed = folder / "cchia" / phase
    if (sealed / "assessment.json").is_file():
        assessment = json.loads((sealed / "assessment.json").read_text("utf-8"))
        collectors = assessment["scope"]["collectors"]
        found["passes"][phase] = {
            "collectors": {c["collector_id"]: c["status"] for c in collectors},
            "record": json.loads((sealed / "engine-record.json").read_text("utf-8")),
        }
if (folder / "manifest.json").is_file():
    found["files"] = list(json.loads((folder / "manifest.json").read_text("utf-8"))["files"])
    found["problems"] = verify_evidence(folder)
print(json.dumps(found))
"""
_SEARCH = """
import sys
from pathlib import Path
value = sys.stdin.buffer.read()
assert len(value) > 8
for path in (Path(sys.argv[1]) / sys.argv[2]).rglob("*"):
    if path.is_file() and value in path.read_bytes():
        print(path)
print("searched")
"""


def require_cchia_on(cluster: Cluster) -> None:
    """Fail, never skip: these tests were asked for and this deployment cannot run them."""
    if not cchia_is_on(cluster):
        pytest.fail(
            "this test needs CCHIA turned on and this deployment has it off (the default,"
            f" ADR-017 amendment 2): run '{TURN_ON}' first"
        )


def require_cchia_off(cluster: Cluster) -> None:
    if cchia_is_on(cluster):
        pytest.fail(
            "this test is of the default deployment and this one has CCHIA turned on: run"
            f" '{TURN_OFF}' first, without CCHIA=on"
        )


def ctl(cluster: Cluster, *argv: str) -> Any:
    done = cluster.exec("controller", "bladerunner-ctl", *argv, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def start(cluster: Cluster, name: str) -> str:
    """Open a session on the pod ``name``; its before-pass is over when this returns."""
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "900", "--actor", "it-operator",
    )  # fmt: skip
    return str(opened["session_id"])


def close(cluster: Cluster, session_id: str) -> Any:
    return ctl(cluster, "hunt", "close", session_id, "--actor", "it-operator")


def abort(cluster: Cluster, session_id: str) -> None:
    """Abort, whatever state the session is in: for the end of a test."""
    cluster.exec(
        "controller", "bladerunner-ctl", "hunt", "abort", session_id, "--actor", "it-operator",
        check=False,
    )  # fmt: skip


@contextmanager
def session(cluster: Cluster, name: str) -> Iterator[str]:
    session_id = start(cluster, name)
    try:
        yield session_id
    finally:
        abort(cluster, session_id)


def evidence(cluster: Cluster, session_id: str) -> dict[str, Any]:
    """CCHIA's events, what each pass sealed and, once sealed, the manifest's files and problems."""
    done = cluster.exec("engine", "python", "-I", "-c", _READ, EVIDENCE, session_id)
    return dict(json.loads(done.stdout))


def passes(cluster: Cluster, session_id: str) -> dict[str, tuple[str, dict[str, Any]]]:
    """phase -> (type, payload) of each pass the evidence records."""
    events = evidence(cluster, session_id)["events"]
    return {p["phase"]: (kind, p) for kind, p in events if "phase" in p}


def files_holding(cluster: Cluster, session_id: str, value: bytes) -> list[str]:
    """The files of the session's evidence that hold ``value``, which travels on stdin."""
    done = cluster.exec_stdin(value, "engine", "python", "-I", "-c", _SEARCH, EVIDENCE, session_id)
    assert done.returncode == 0, done.stderr
    *found, last = done.stdout.split()
    assert last == "searched"
    return found


def pair(cluster: Cluster, session_id: str) -> set[str]:
    """Which of the session's cchia Role and RoleBinding are there."""
    found = set()
    for kind, named in (("role", role_name), ("rolebinding", binding_name)):
        done = cluster.kubectl(
            "get", kind, named(session_id, "cchia"), "-n", AGENTS, "--ignore-not-found",
            "-o", "name",
        )  # fmt: skip
        if done.stdout.strip():
            found.add(kind)
    return found


def ask_token(cluster: Cluster, session_id: str, name: str) -> tuple[CchiaToken | None, str]:
    """A token of CCHIA's account, asked of the real granter as the engine does, and its code."""
    key = OrderKey(cluster.secret("bladerunner-k-grant", "k_grant").rstrip(b"\r\n"))
    uid = str(cluster.get("pod", name, "-n", AGENTS)["metadata"]["uid"])
    with cluster.port_forward("deploy/bladerunner-granter", 8080) as url:
        order = new_order(
            kind=KIND_GRANT,
            session_id=session_id,
            decision_id=None,
            action="cchia_token",
            target=OrderTarget(kind="Pod", namespace=AGENTS, name=name, uid=uid),
            now=time.time(),
        )
        host, port = url.removeprefix("http://").split(":")
        ok, code, sealed = post_token_envelope(host, int(port), sign_order(key, order), 10.0)
    if not ok:
        return None, code
    assert sealed is not None
    return open_token(key, order, sealed), code


# --- the controller pod and CCHIA's container ----------------------------------------------------


def controller_pod(cluster: Cluster) -> dict[str, Any]:
    listed = cluster.get(
        "pods", "-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller"
    )["items"]
    (pod,) = [p for p in listed if "deletionTimestamp" not in p["metadata"]]
    return dict(pod)


def container(cluster: Cluster, name: str) -> dict[str, Any]:
    """The status of one container of the controller pod."""
    statuses = controller_pod(cluster)["status"].get("containerStatuses", [])
    (found,) = [s for s in statuses if s["name"] == name]
    return dict(found)


def wait_for_cchia(cluster: Cluster) -> None:
    """Until CCHIA's container runs: the kubelet waits longer after each of its ends (5 min)."""
    until(lambda: "running" in container(cluster, "cchia")["state"], 330, "cchia's container")


def stop_container(cluster: Cluster) -> int:
    """Kill CCHIA's container from the kind node; how many times it had been restarted."""
    node = str(controller_pod(cluster)["spec"]["nodeName"])
    status = container(cluster, "cchia")
    runtime_id = str(status["containerID"]).removeprefix("containerd://")
    on_node(node, "crictl", "stop", "--timeout", "0", runtime_id)
    return int(status["restartCount"])


def freeze_the_run(cluster: Cluster) -> None:
    """Stop (SIGSTOP), from the node, the processes of the next run as soon as there is one, so it
    is still in progress for as long as a test needs. A kill ends a stopped process all the same."""
    node = str(controller_pod(cluster)["spec"]["nodeName"])
    script = (
        f"for i in $(seq 600); do p=$(pgrep -f '{_RUN}') && kill -STOP $p && exit 0;"
        " sleep 0.05; done; exit 1"
    )
    done = on_node(node, "sh", "-c", script, check=False)
    assert done.returncode == 0, "no run of CCHIA was seen on the node"


def assert_nothing_of_cchia_is_left(cluster: Cluster) -> None:
    """What the ``cchia`` component adds is not there, after turning it off or if it never was."""
    for deployment in ("bladerunner-controller", "bladerunner-granter"):
        spec = cluster.get("deployment", deployment, "-n", SYSTEM)["spec"]["template"]["spec"]
        assert "cchia" not in {c["name"] for c in spec["containers"]}
        assert not [v["name"] for v in spec["volumes"] if v["name"].startswith("cchia-")]
        for found in spec["containers"]:
            assert "BLADERUNNER_CCHIA" not in {e["name"] for e in found.get("env", [])}
    running = {c["name"] for c in controller_pod(cluster)["spec"]["containers"]}
    assert running == {"controller", "engine"}
    for kind in ("role", "rolebinding"):
        right = cluster.kubectl(
            "get", kind, TOKEN_RIGHT, "-n", SYSTEM, "--ignore-not-found", "-o", "name"
        )
        assert right.stdout.strip() == "", kind
        listed = cluster.kubectl("get", kind, "-n", AGENTS, "-o", "name").stdout.split()
        assert [name for name in listed if name.endswith("-cchia")] == []
    may = cluster.kubectl(
        "auth", "can-i", "create", "serviceaccounts", "--subresource=token", "-n", SYSTEM,
        f"--as=system:serviceaccount:{SYSTEM}:bladerunner-granter", check=False,
    )  # fmt: skip
    assert may.stdout.strip() == "no", may.stderr
    assert ctl(cluster, "status")["engine"]["cchia"] == "off"
