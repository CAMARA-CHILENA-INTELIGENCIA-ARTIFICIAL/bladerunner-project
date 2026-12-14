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
from pathlib import Path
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


def test_an_open_takes_no_mode_and_a_session_stays_observe_until_promoted(
    cluster: Cluster, pods: Pods
) -> None:
    """Every open is observe (ADR-015): ``--mode enforce`` is not an option any more."""
    name = "it-ctl-enforce"
    pods.create(name)
    done = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--mode", "enforce", "--actor", "it-operator", check=False,
    )  # fmt: skip
    assert done.returncode == 2 and "unrecognized arguments: --mode" in done.stderr


def _signed_ctl(
    cluster: Cluster, request_argv: tuple[str, ...], signed_argv: tuple[str, ...]
) -> Any:
    """A signed command as an operator runs it: ``--request``, sign the bytes with the kind test
    key, then ``--signed`` with the request and its signature on stdin."""
    request = cluster.exec("controller", "bladerunner-ctl", *request_argv, "--request").stdout
    signature = cluster.sign(request.encode("ascii"))
    done = cluster.exec_stdin(
        request.encode("ascii") + signature,
        "controller",
        "bladerunner-ctl",
        *signed_argv,
        "--signed",
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_hunt_extend_through_the_deployed_controller_moves_the_deadline(
    cluster: Cluster, pods: Pods
) -> None:
    name = "it-ctl-extend"
    pods.create(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    try:
        before = ctl(cluster, "hunt", "status", session_id)["expires_at"]
        argv = ("hunt", "extend", session_id, "--seconds", "300", "--actor", "it-operator")
        extended = _signed_ctl(cluster, argv, argv)
        assert extended["expires_at"] != before
        assert ctl(cluster, "hunt", "status", session_id)["expires_at"] == extended["expires_at"]
    finally:
        ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)


def test_an_extension_signed_by_an_unlisted_key_is_rejected_on_kind(
    cluster: Cluster, pods: Pods, tmp_path: Path
) -> None:
    name = "it-ctl-extend-bad"
    pods.create(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    try:
        before = ctl(cluster, "hunt", "status", session_id)["expires_at"]
        argv = ("hunt", "extend", session_id, "--seconds", "300", "--actor", "it-operator")
        request = cluster.exec("controller", "bladerunner-ctl", *argv, "--request").stdout
        stranger = cluster.new_key(tmp_path / "stranger")
        signature = cluster.sign(request.encode("ascii"), key=stranger)
        done = cluster.exec_stdin(
            request.encode("ascii") + signature, "controller", "bladerunner-ctl", *argv, "--signed"
        )
        assert done.returncode == 1 and "refused" in done.stderr
        assert ctl(cluster, "hunt", "status", session_id)["expires_at"] == before
    finally:
        ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)
