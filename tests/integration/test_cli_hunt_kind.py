# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C18 on kind-bladerunner: ``bladerunner-ctl`` run with ``kubectl exec`` in the controller
container, as an operator runs it. The session is opened by the engine container of the pod,
whose grant sender reaches the granter Service in the cluster (past its NetworkPolicy, which
admits the controller pod); the abort from the CLI closes the session and the granter deletes
its RoleBinding."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import pytest

from bladerunner.k8s.session_rbac import binding_name
from tests.integration.cluster import AGENTS, Cluster
from tests.integration.conftest import Pods

pytestmark = pytest.mark.integration

CONTROLLER = "system:serviceaccount:bladerunner-system:bladerunner-controller"


def _until(check: Callable[[], bool], timeout_s: float, what: str) -> None:
    deadline = time.monotonic() + timeout_s
    while not check():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.5)


def ctl(cluster: Cluster, *argv: str, check: bool = True) -> Any:
    done = cluster.exec("controller", "bladerunner-ctl", *argv, check=False)
    if not check:
        return done
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _bound(cluster: Cluster, session_id: str) -> bool:
    done = cluster.kubectl(
        "get", "rolebinding", binding_name(session_id, "observe"), "-n", AGENTS,
        "--ignore-not-found", "-o", "name",
    )  # fmt: skip
    return bool(done.stdout.strip())


def test_abort_from_the_cli_closes_the_session_and_its_binding_goes(
    cluster: Cluster, pods: Pods
) -> None:
    name = "it-ctl-abort"
    pods.create(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    assert (opened["mode"], opened["state"]) == ("observe", "observing")
    try:
        _until(lambda: _bound(cluster, session_id), 30, "the observe binding")
        listed = ctl(cluster, "status")["engine"]["sessions"]
        assert session_id in [item["session_id"] for item in listed]
        aborted = ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator")
        assert aborted == {"state": "closed"}
        _until(lambda: not _bound(cluster, session_id), 30, "the binding to go")
        gone = ctl(cluster, "hunt", "status", session_id, check=False)
        assert gone.returncode == 1 and "refused: no_session" in gone.stderr
    finally:
        ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)


def test_enforce_without_the_policy_is_refused_in_the_pod(cluster: Cluster, pods: Pods) -> None:
    name = "it-ctl-enforce"
    pods.create(name)
    done = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--mode", "enforce", "--actor", "it-operator", check=False,
    )  # fmt: skip
    assert done.returncode == 1 and "refused: enforce_needs_policy" in done.stderr
