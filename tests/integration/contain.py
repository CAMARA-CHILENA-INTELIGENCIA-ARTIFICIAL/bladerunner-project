# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Helpers of the kind tests of a session's contain grant (ADR-015 items 5 and 6): the real
granter reached through ``kubectl port-forward``, the session's isolation policy as the actuator
would create it, ``auth can-i`` and the objects of a session read back."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from bladerunner.k8s.session_rbac import CALICO_GROUP, SESSION_LABEL, isolation_name
from bladerunner.policy.capability import OrderKey, OrderTarget
from bladerunner.policy.grants import GrantSender
from tests.integration.cluster import AGENTS, CLUSTER, SYSTEM, Cluster

GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
ACTUATOR = f"system:serviceaccount:{SYSTEM}:bladerunner-actuator"
# An administrator as bladerunner-quarantine-label and bladerunner-calico-precedence exempt one
# (ADR-016, third amendment): kind's own admin is in kubeadm:cluster-admins, not system:masters.
MASTERS = ("--as=bladerunner-it-admin", "--as-group=system:masters")
CALICO_POLICIES = f"networkpolicies.{CALICO_GROUP}"


def until(
    check: Callable[[], bool],
    timeout_s: float,
    what: str,
    seen: Callable[[], object] | None = None,
) -> None:
    """Poll ``check``. ``seen`` is asked at the timeout, for what the message shows."""
    deadline = time.monotonic() + timeout_s
    while not check():
        if time.monotonic() >= deadline:
            tail = "" if seen is None else f": {seen()}"
            raise AssertionError(f"timed out waiting for {what}{tail}")
        time.sleep(0.5)


def between_runs(status: Mapping[str, Any]) -> bool:
    """Whether a container's status says that the kubelet waits to start it again. For most of the
    back-off it says ``terminated``: ``CrashLoopBackOff`` may show for a moment only. Not after the
    first two runs: the first has no back-off, and the second the shortest."""
    state = status.get("state") or {}
    waiting = (state.get("waiting") or {}).get("reason") == "CrashLoopBackOff"
    return status.get("restartCount", 0) >= 2 and ("terminated" in state or waiting)


def on_node(node: str, *command: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run ``command`` on a node of the kind cluster, past the API and its admission."""
    assert node.startswith(f"{CLUSTER}-"), node  # this cluster's own node, nothing else
    done = subprocess.run(
        ["docker", "exec", node, *command],
        capture_output=True, text=True, encoding="utf-8", timeout=60, check=False,
    )  # fmt: skip
    assert not check or done.returncode == 0, done.stderr
    return done


def container_on_node(cluster: Cluster, pod: str, name: str) -> tuple[str, str]:
    """The node of ``pod`` and the runtime's id of its container ``name``."""
    live = cluster.get("pod", pod, "-n", AGENTS)
    statuses = [
        status
        for key in ("containerStatuses", "ephemeralContainerStatuses")
        for status in live["status"].get(key, [])
        if status["name"] == name
    ]
    (status,) = statuses
    return str(live["spec"]["nodeName"]), str(status["containerID"]).removeprefix("containerd://")


# One line a process of the node: its pid, its pid namespace, its real user, its state and its pid in
# each namespace, the innermost last. One that ends meanwhile gives a short line, or none.
_PROCESSES = r"""
for p in /proc/[0-9]*; do
  ns="$(readlink "$p/ns/pid" 2>/dev/null)" || continue
  echo "${p#/proc/} $ns $(awk '/^State:/ {s=$2} /^Uid:/ {u=$2} /^NSpid:/ {$1=""; n=$0}
    END {print u, s n}' "$p/status" 2>/dev/null)"
done
"""


def process_states(listed: str, pid: int) -> list[str]:
    """The state of each process of the container whose first process is ``pid`` on the node: of
    its namespace and its user, but PID 1 there (which no stopper can stop) and the zombies."""
    rows = [line.split() for line in listed.splitlines()]
    found = {int(row[0]): row[1:] for row in rows if len(row) >= 5}
    assert pid in found, f"no process {pid} on the node"
    namespace, user = found[pid][:2]
    return [
        state
        for other, uid, state, *pids in found.values()
        if (other, uid) == (namespace, user) and state != "Z" and pids[-1] != "1"
    ]


def states_on_node(cluster: Cluster, pod: str, name: str) -> list[str]:
    """``process_states`` of a container, with nothing run in its pod."""
    node, container = container_on_node(cluster, pod, name)
    told = json.loads(on_node(node, "crictl", "inspect", "-o", "json", container).stdout)
    return process_states(on_node(node, "sh", "-c", _PROCESSES).stdout, int(told["info"]["pid"]))


def exec_on_node(
    cluster: Cluster, pod: str, name: str, *command: str, check: bool = True
) -> subprocess.CompletedProcess[str]:
    """Run ``command`` in a container of ours as its own user, from the node: no ``kubectl exec``
    reaches one (``bladerunner-reserved-exec``)."""
    node, container = container_on_node(cluster, pod, name)
    return on_node(node, "crictl", "exec", container, *command, check=check)


@contextmanager
def granter_sender(cluster: Cluster) -> Iterator[GrantSender]:
    """A started ``GrantSender`` with the cluster's ``K_grant``, posting to the granter Deployment
    through a port-forward (past its NetworkPolicy)."""
    key = OrderKey(cluster.secret("bladerunner-k-grant", "k_grant").rstrip(b"\r\n"))
    with cluster.port_forward("deploy/bladerunner-granter", 8080) as url:
        sender = GrantSender(key, url, timeout_s=10.0, poll_s=0.05)
        sender.start()
        try:
            yield sender
        finally:
            sender.close()


def grant_contain(
    sender: GrantSender, session_id: str, pod: str, uid: str, expires_at: int
) -> dict[str, object]:
    """Ask the real granter for the session's contain grant (marked promoted, as the engine does
    after a signed promotion): the scope it resolved with its own reads."""
    sender.register(
        session_id, lambda: OrderTarget(kind="Pod", namespace=AGENTS, name=pod, uid=uid)
    )
    answer = sender.ask_contain(session_id, expires_at, wait_s=30)
    assert answer == ("granted", "granted"), answer
    scope = sender.contain_scope(session_id)
    assert scope is not None
    return scope


def isolation_policy(session_id: str, **spec: Any) -> dict[str, Any]:
    """The narrow isolation of ``session_id`` in the shape the actuator writes and the admission
    policies admit (labelled with its session), with ``spec`` changed."""
    found: dict[str, Any] = {
        "selector": f"bladerunner.io/quarantine == '{session_id}'",
        "types": ["Ingress", "Egress"],
        "ingress": [{"action": "Deny"}],
        "egress": [{"action": "Deny"}],
        "order": 10,
    }
    found.update(spec)
    return {
        "apiVersion": f"{CALICO_GROUP}/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": isolation_name(session_id),
            "namespace": AGENTS,
            "labels": {SESSION_LABEL: session_id},
        },
        "spec": found,
    }


def create_as_actuator(
    cluster: Cluster, obj: dict[str, Any], *, dry_run: bool = False
) -> tuple[bool, str]:
    """``kubectl create`` of ``obj`` as the actuator: (admitted, stderr)."""
    extra = ["--dry-run=server"] if dry_run else []
    done = cluster.kubectl(
        "create", f"--as={ACTUATOR}", *extra, "-o", "json", "-f", "-",
        input=json.dumps(obj), check=False,
    )  # fmt: skip
    return done.returncode == 0, done.stderr


def can_i(cluster: Cluster, user: str, verb: str, target: str, namespace: str = AGENTS) -> bool:
    """``kubectl auth can-i <verb> <target>``; ``target`` is ``<resource>`` or
    ``<resource>/<name>``."""
    done = cluster.kubectl(
        "auth", "can-i", verb, target, "-n", namespace, f"--as={user}", check=False
    )
    answer = done.stdout.strip()
    assert answer in ("yes", "no"), done.stderr
    return answer == "yes"


def present(cluster: Cluster, kind: str, name: str, namespace: str = AGENTS) -> bool:
    done = cluster.kubectl(
        "get", kind, name, "-n", namespace, "--ignore-not-found", "-o", "name", check=False
    )
    assert done.returncode == 0, done.stderr
    return bool(done.stdout.strip())


def remove_session(cluster: Cluster, session_id: str) -> None:
    """As the administrator: the session's Roles, bindings and isolation policy."""
    selector = f"{SESSION_LABEL}={session_id}"
    for kind in ("rolebinding", "role"):
        cluster.kubectl("delete", kind, "-n", AGENTS, "-l", selector, "--ignore-not-found")
    cluster.kubectl(
        "delete", CALICO_POLICIES, isolation_name(session_id), "-n", AGENTS, "--ignore-not-found"
    )
