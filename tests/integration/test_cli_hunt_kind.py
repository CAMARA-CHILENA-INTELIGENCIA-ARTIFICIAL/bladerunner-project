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

from bladerunner.k8s.session_rbac import binding_name, role_name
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
    pods.run(name)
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


def test_the_cli_has_no_mode_option_on_an_open(cluster: Cluster, pods: Pods) -> None:
    """Every open is observe (ADR-015): ``bladerunner-ctl`` has no ``--mode`` option; argparse
    refuses it (a usage error) before anything reaches the controller."""
    name = "it-ctl-enforce"
    pods.create(name)
    done = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--mode", "enforce", "--actor", "it-operator", check=False,
    )  # fmt: skip
    assert done.returncode == 2 and "unrecognized arguments: --mode" in done.stderr


def _signed_ctl(
    cluster: Cluster,
    request_argv: tuple[str, ...],
    signed_argv: tuple[str, ...],
    signed: str = "--signed",
) -> Any:
    """A signed command as an operator runs it: ``--request``, sign the bytes with the kind test
    key, then ``--signed`` with the request and its signature on stdin (``proposals
    submit-approval`` always reads them and has no such option)."""
    request = cluster.exec("controller", "bladerunner-ctl", *request_argv, "--request").stdout
    signature = cluster.sign(request.encode("ascii"))
    done = cluster.exec_stdin(
        request.encode("ascii") + signature,
        "controller",
        "bladerunner-ctl",
        *signed_argv,
        *([signed] if signed else []),
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_hunt_extend_through_the_deployed_controller_moves_the_deadline(
    cluster: Cluster, pods: Pods
) -> None:
    name = "it-ctl-extend"
    pods.run(name)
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
    pods.run(name)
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


# Run in the controller container with the image's own code: one request on a socket, the answer
# (or the refusal) as one JSON line. The operator socket relays to the engine socket as it came.
_ASK = """
import json, sys
from pathlib import Path
from bladerunner.controller.server import unix_client
from bladerunner.controller.wire import RequestRefused, call
path, op, args = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
try:
    with unix_client(Path(path), 10.0) as conn:
        print(json.dumps({"result": call(conn, op, args, deadline_s=10.0)}))
except RequestRefused as exc:
    print(json.dumps({"refused": exc.code}))
"""
OPERATOR_SOCKET = "/run/bladerunner/control/control.sock"
ENGINE_SOCKET = "/run/bladerunner/engine/engine.sock"


def _ask(cluster: Cluster, path: str, op: str, args: dict[str, object]) -> dict[str, object]:
    done = cluster.exec("controller", "python", "-I", "-c", _ASK, path, op, json.dumps(args))
    answer = json.loads(done.stdout)
    assert type(answer) is dict
    return answer


def test_hunt_start_enforce_is_refused_through_the_controller(cluster: Cluster, pods: Pods) -> None:
    """ADR-015 item 1 on the deployed pod: an open that asks for ``enforce`` (what an older
    controller, or a compromised one, could send) is refused by the engine with
    ``open_is_observe_only``, whether the controller relays it or it is sent straight to the
    engine socket. No session opens and no binding is made. The same open in ``observe`` opens."""
    name = "it-ctl-enforce"
    pods.run(name)
    args: dict[str, object] = {
        "namespace": AGENTS, "kind": "Pod", "name": name, "ttl_s": 600,
        "mode": "enforce", "policy": None, "actor": "it-operator",
    }  # fmt: skip

    def session_ids() -> set[str]:
        return {str(item["session_id"]) for item in ctl(cluster, "status")["engine"]["sessions"]}

    before = session_ids()
    try:
        for path in (OPERATOR_SOCKET, ENGINE_SOCKET):
            answer = _ask(cluster, path, "session.open", args)
            assert answer == {"refused": "open_is_observe_only"}
        assert session_ids() - before == set()  # no session opened (others may have ended)
        labelled = cluster.kubectl(
            "get", "rolebindings", "-n", AGENTS, "-l", "bladerunner.io/session", "-o", "json"
        ).stdout
        assert [
            b for b in json.loads(labelled)["items"]
            if b["metadata"].get("annotations", {}).get("bladerunner.io/target-pod") == name
        ] == []  # fmt: skip
        opened = _ask(cluster, OPERATOR_SOCKET, "session.open", {**args, "mode": "observe"})
        assert "result" in opened, opened
        assert session_ids() - before == {opened["result"]["session_id"]}  # type: ignore[index]
    finally:
        for session_id in session_ids() - before:  # whatever this test opened, even by mistake
            ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)


def test_a_signed_promotion_through_the_deployed_controller(cluster: Cluster, pods: Pods) -> None:
    """``hunt promote`` signed with the kind test key: the engine verifies it, the session goes to
    ``enforce`` and the granter makes the session's contain Role, naming the target pod, bound to
    the actuator. The abort revokes it."""
    name = "it-ctl-promote"
    uid = pods.run(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    contain = role_name(session_id, "contain")
    actuator = "system:serviceaccount:bladerunner-system:bladerunner-actuator"

    def contained() -> bool:
        done = cluster.kubectl(
            "get", "role,rolebinding", contain, "-n", AGENTS, "--ignore-not-found", "-o", "name",
        )  # fmt: skip
        return len(done.stdout.split()) == 2

    def can_patch() -> str:
        return cluster.kubectl(
            "auth", "can-i", "patch", f"pod/{name}", "-n", AGENTS, f"--as={actuator}",
            check=False,
        ).stdout.strip()  # fmt: skip

    try:
        assert ctl(cluster, "hunt", "status", session_id)["mode"] == "observe"
        assert not contained() and can_patch() == "no"
        argv = ("hunt", "promote", session_id, "--actor", "it-operator")
        promoted = _signed_ctl(cluster, argv, argv)
        assert (promoted["mode"], promoted["contain"]["answer"]) == ("enforce", "granted")
        assert ctl(cluster, "hunt", "status", session_id)["mode"] == "enforce"
        _until(contained, 30, "the contain Role and binding")
        role = cluster.get("role", contain, "-n", AGENTS)
        annotations = role["metadata"]["annotations"]
        assert (
            annotations["bladerunner.io/target-pod"],
            annotations["bladerunner.io/target-pod-uid"],
        ) == (name, uid)
        assert role["rules"][0]["resourceNames"] == [name]
        binding = cluster.get("rolebinding", contain, "-n", AGENTS)
        assert binding["subjects"][0]["name"] == "bladerunner-actuator"
        assert can_patch() == "yes"
        ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator")
        _until(lambda: not contained(), 30, "the revoke of contain")
        assert can_patch() == "no"
    finally:
        ctl(cluster, "hunt", "abort", session_id, "--actor", "it-operator", check=False)
