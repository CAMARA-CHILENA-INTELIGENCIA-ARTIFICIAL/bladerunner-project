# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C21 on kind-bladerunner: docs/runbooks/emergency-shutdown.md, run as written.

A session is open (its observe binding made by the granter in the cluster), and a "compromised
controller" recreates that binding, impersonating the granter's ServiceAccount (the only identity
the admission policy lets create a session binding). The last test (K18) does the same with the
contain Role and binding of a session whose containment is in place:

* while a controller pod runs, a thread of the test puts it back whenever it is gone;
* during the deletion block too: ``kubectl`` on the runbook's ``PATH`` is a wrapper of the pinned
  kubectl that, right after each of the first ``LINGER`` deletions of that binding, creates it
  again before the runbook's next pass looks (a request already in flight when the pod went, or a
  straggler). The runbook has to delete it ``LINGER + 1`` times and still finish clean.

The runbook's blocks, extracted from the document, run in Git Bash or bash with
``bash -euo pipefail``, with the isolated kubeconfig of kind-bladerunner (checked by the context
guard). Afterwards no RoleBinding has a ``bladerunner-session-*`` roleRef in any namespace, and
``can-i`` says no for the ServiceAccounts. The deployment is scaled back up whatever happens.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess  # nosec B404 - bash on the runbook's own blocks, fixed argv
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from bladerunner.k8s.session_rbac import (
    ContainScope,
    Owner,
    binding_name,
    contain_role,
    is_session_ref,
    is_session_role,
    isolation_name,
    role_name,
    session_binding,
)
from tests.integration.cluster import AGENTS, CONTEXT, SYSTEM, Cluster, tool
from tests.integration.conftest import Pods
from tests.integration.contain import (
    ACTUATOR,
    CALICO_POLICIES,
    can_i,
    create_as_actuator,
    grant_contain,
    granter_sender,
    isolation_policy,
    present,
    remove_session,
)
from tests.integration.test_cli_hunt_kind import _until, ctl
from tests.integration.test_rungs_kind import Hunt, hunt, policy, urls
from tests.integration.test_session_role_kind import HOSTILE_UID
from tests.integration.test_without_a_policy_binding_kind import (
    _self_binding,
    _wildcard,
    _without_binding,
)
from tests.integration.workloads import (
    SHARED,
    UNTOUCHED,
    contain_workloads,
    containment_of,
    pod_of,
    states,
)
from tests.test_runbook import RUNBOOK, script
from tests.test_spike_scripts import _bash

__all__ = ["hunt", "policy", "urls"]  # fixtures

pytestmark = pytest.mark.integration

DEPLOYMENTS = ("bladerunner-controller", "bladerunner-granter", "bladerunner-actuator")
GRANTER = f"system:serviceaccount:{SYSTEM}:bladerunner-granter"
LINGER = 2  # recreations during the deletion block; the block makes at most 5 passes


def _session_bindings(cluster: Cluster) -> list[str]:
    found = cluster.get("rolebindings", "--all-namespaces")["items"]
    return [
        f"{item['metadata']['namespace']}/{item['metadata']['name']}"
        for item in found
        if is_session_ref(str(item["roleRef"]["name"]))  # br-<session>-observe too (E5)
    ]


def _session_roles(cluster: Cluster) -> list[str]:
    found = cluster.get("roles", "--all-namespaces")["items"]
    return [
        f"{item['metadata']['namespace']}/{item['metadata']['name']}"
        for item in found
        if is_session_role(item["metadata"]["name"])
    ]


def _controller_runs(cluster: Cluster) -> bool:
    done = cluster.kubectl(
        "get", "pods", "-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-controller",
        "-o", "name", check=False,
    )  # fmt: skip
    return done.returncode == 0 and bool(done.stdout.strip())


class Recreator:
    """The compromised controller: while a controller pod runs, it puts the binding back."""

    def __init__(self, cluster: Cluster, obj: dict[str, Any]) -> None:
        metadata = obj["metadata"]
        self._cluster = cluster
        self._kind = str(obj["kind"]).lower()
        self._name, self._namespace = metadata["name"], metadata["namespace"]
        self.copy = {
            "apiVersion": obj["apiVersion"],
            "kind": obj["kind"],
            "metadata": {
                "name": self._name,
                "namespace": self._namespace,
                "labels": metadata.get("labels", {}),
                "annotations": metadata.get("annotations", {}),
            },
            **{part: obj[part] for part in ("rules", "roleRef", "subjects") if part in obj},
        }
        self.recreated = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _present(self) -> bool:
        done = self._cluster.kubectl(
            "get", self._kind, self._name, "-n", self._namespace, "--ignore-not-found",
            "-o", "name", check=False,
        )  # fmt: skip
        return bool(done.stdout.strip())

    def _create(self) -> bool:
        return self._cluster.create(self.copy, as_user=GRANTER).returncode == 0

    def _loop(self) -> None:
        while not self._stop.is_set() and _controller_runs(self._cluster):
            created = not self._present() and self._create()
            self.recreated += int(created)
            self._stop.wait(0.3)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(30)


@pytest.fixture
def restored(cluster: Cluster) -> Iterator[None]:
    """Whatever happens, the control plane is scaled back up and rolled out afterwards."""
    try:
        yield
    finally:
        for name in DEPLOYMENTS:
            cluster.kubectl("scale", "deployment", name, "-n", SYSTEM, "--replicas=1")
        for name in DEPLOYMENTS:
            cluster.kubectl(
                "rollout", "status", f"deployment/{name}", "-n", SYSTEM, "--timeout=180s"
            )
        cluster.kubectl(
            "delete", "rolebinding", "-n", AGENTS, "-l", "bladerunner.io/session",
            "--ignore-not-found",
        )  # fmt: skip


def _lingering_kubectl(folder: Path, kubectl: str, binding: dict[str, Any]) -> Path:
    """A ``kubectl`` that runs the pinned one and, after each of the first ``LINGER`` deletions
    of ``binding``, creates it again as the granter. Returns the file that counts them."""
    copy, count = folder / "binding.json", folder / "recreated"
    copy.write_text(json.dumps(binding), encoding="utf-8")
    count.write_text("0", encoding="ascii")
    name = binding["metadata"]["name"]
    wrapper = folder / "kubectl"
    wrapper.write_text(
        f"""#!/usr/bin/env bash
real='{Path(kubectl).as_posix()}'
"$real" "$@"
status=$?
n="$(cat '{count.as_posix()}')"
if [[ "$status" -eq 0 && " $* " == *" delete rolebinding {name} "* && "$n" -lt {LINGER} ]]; then
  if "$real" create --as='{GRANTER}' -f '{copy.as_posix()}' >/dev/null; then
    echo "$((n + 1))" > '{count.as_posix()}'  # only one that did come back
  fi
fi
exit "$status"
""",
        encoding="utf-8",
        newline="\n",
    )
    wrapper.chmod(0o755)
    return count


def _runbook_env(cluster: Cluster, wrapper_folder: Path) -> dict[str, str]:
    kubectl = tool("kubectl")
    assert kubectl is not None
    config = yaml.safe_load(cluster.kubeconfig.read_text(encoding="utf-8"))
    assert config["current-context"] == CONTEXT  # the guard: only kind-bladerunner
    env = dict(os.environ)
    env["KUBECONFIG"] = str(cluster.kubeconfig)
    path = [str(wrapper_folder), str(Path(kubectl).parent), env.get("PATH", "")]
    env["PATH"] = os.pathsep.join(path)
    env.pop("BR_NS", None)
    return env


def test_the_runbook_leaves_no_session_binding_and_no_session_right(
    cluster: Cluster, pods: Pods, restored: None, tmp_path: Path
) -> None:
    name = "it-runbook"
    pods.run(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    session_id = opened["session_id"]
    binding = binding_name(session_id, "observe")
    _until(lambda: f"{AGENTS}/{binding}" in _session_bindings(cluster), 30, "the observe binding")
    found = cluster.get("rolebinding", binding, "-n", AGENTS)
    recreator = Recreator(cluster, found)
    kubectl = tool("kubectl")
    assert kubectl is not None
    wrapper_folder = tmp_path / "bin"
    wrapper_folder.mkdir()
    lingered = _lingering_kubectl(wrapper_folder, kubectl, recreator.copy)
    cluster.kubectl("delete", "rolebinding", binding, "-n", AGENTS)
    recreator.start()
    _until(lambda: recreator.recreated >= 1, 30, "the compromised controller to recreate it")
    path = tmp_path / "runbook.sh"
    path.write_text(script(), encoding="utf-8", newline="\n")
    try:
        done = subprocess.run(  # nosec B603 - bash on the runbook's blocks
            [_bash(), "-euo", "pipefail", path.as_posix()],
            env=_runbook_env(cluster, wrapper_folder),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
    finally:
        recreator.stop()
    assert done.returncode == 0, done.stdout + done.stderr
    # The deletions ran against the recreations, each one deleted again, then a clean pass.
    assert lingered.read_text(encoding="ascii").strip() == str(LINGER)
    assert "no session RoleBinding is left (pass" in done.stdout
    assert "no session right is left" in done.stdout
    assert _session_bindings(cluster) == []
    assert _session_roles(cluster) == []  # E5: the session Roles go with the bindings
    for name in DEPLOYMENTS:
        deployment = cluster.get("deployment", name, "-n", SYSTEM)
        assert deployment["spec"]["replicas"] == 0
    for sa, verb, resource, sub in (
        ("bladerunner-controller", "get", "pods", "log"),
        ("bladerunner-controller", "patch", "pods", "ephemeralcontainers"),
        ("bladerunner-actuator", "patch", "pods", None),
    ):
        extra = [f"--subresource={sub}"] if sub else []
        answer = cluster.kubectl(
            "auth", "can-i", verb, resource, *extra, "-n", AGENTS,
            f"--as=system:serviceaccount:{SYSTEM}:{sa}", check=False,
        ).stdout.strip()  # fmt: skip
        assert answer == "no", (sa, verb, resource, sub)
    sa_names = {
        item["metadata"]["name"] for item in cluster.get("serviceaccounts", "-n", SYSTEM)["items"]
    }
    assert {"bladerunner-controller", "bladerunner-granter", "bladerunner-actuator"} <= sa_names
    assert is_session_ref(found["roleRef"]["name"])


STUCK = "bladerunner.io/it-stuck"  # a finalizer only this test sets: the pod stays Terminating


def _set_finalizer(cluster: Cluster, pod: str, value: list[str] | None) -> None:
    cluster.kubectl(
        "patch", pod, "-n", SYSTEM, "--type=merge",
        "-p", json.dumps({"metadata": {"finalizers": value}}),
    )  # fmt: skip


def test_a_pod_stuck_terminating_does_not_keep_the_session_bindings(
    cluster: Cluster, pods: Pods, restored: None, tmp_path: Path
) -> None:
    """Final review CR I3: a pod that never leaves Terminating (a lost node; here a finalizer on
    the actuator's pod) does not stop the runbook before the session bindings go. The run fails
    at its end, naming the pod, with no session binding and no session right left."""
    name = "it-runbook-stuck"
    pods.run(name)
    # Right after the previous test scaled the control plane back up, the first grant can be lost
    # (the new controller pod's network policy is not programmed yet): the engine sends it again
    # with a backoff (W5), so the open succeeds the first time.
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    wanted = f"{AGENTS}/{binding_name(opened['session_id'], 'observe')}"
    _until(lambda: wanted in _session_bindings(cluster), 30, "the observe binding")
    (actuator,) = cluster.kubectl(
        "get", "pods", "-n", SYSTEM, "-l", "app.kubernetes.io/name=bladerunner-actuator",
        "-o", "name",
    ).stdout.split()  # fmt: skip
    _set_finalizer(cluster, actuator, [STUCK])
    path = tmp_path / "runbook.sh"
    path.write_text(script(), encoding="utf-8", newline="\n")
    folder = tmp_path / "bin"
    folder.mkdir()
    try:
        done = subprocess.run(  # nosec B603 - bash on the runbook's blocks
            [_bash(), "-euo", "pipefail", path.as_posix()],
            env=_runbook_env(cluster, folder),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        still = cluster.kubectl("get", actuator, "-n", SYSTEM, "-o", "name", check=False)
    finally:
        _set_finalizer(cluster, actuator, None)
    assert done.returncode != 0, done.stdout + done.stderr
    assert still.stdout.strip() == actuator  # it was still there, Terminating, at the end
    assert actuator.split("/", 1)[1] in done.stderr
    assert "no session RoleBinding is left" in done.stdout
    assert "no session right is left" in done.stdout
    assert _session_bindings(cluster) == []


def _late_kubectl(folder: Path, kubectl: str, binding: dict[str, Any]) -> Path:
    """A ``kubectl`` that runs the pinned one and, at the first ``auth can-i --list`` (step 5's
    start, after step 4), creates ``binding`` again as the granter. Returns the file it marks."""
    copy, mark = folder / "binding.json", folder / "recreated"
    copy.write_text(json.dumps(binding), encoding="utf-8")
    wrapper = folder / "kubectl"
    wrapper.write_text(
        f"""#!/usr/bin/env bash
real='{Path(kubectl).as_posix()}'
if [[ " $* " == *" auth can-i --list "* && ! -e '{mark.as_posix()}' ]]; then
  "$real" create --as='{GRANTER}' -f '{copy.as_posix()}' >/dev/null && touch '{mark.as_posix()}'
fi
exec "$real" "$@"
""",
        encoding="utf-8",
        newline="\n",
    )
    wrapper.chmod(0o755)
    return mark


def test_a_binding_put_back_after_step_4_fails_the_runbook(
    cluster: Cluster, pods: Pods, restored: None, tmp_path: Path
) -> None:
    """An observe binding that comes back after step 4
    (a granter credential that outlived its pod, a GitOps re-apply) grants ``pods/log`` and the
    attach on one named pod, which ``can-i`` without a name never sees. Step 5 lists the session
    objects again: the run fails and names it; it never says that no session right is left."""
    name = "it-runbook-late"
    pods.run(name)
    opened = ctl(
        cluster, "hunt", "start", "--namespace", AGENTS, "--name", name,
        "--ttl", "600", "--actor", "it-operator",
    )  # fmt: skip
    binding = binding_name(opened["session_id"], "observe")
    _until(lambda: f"{AGENTS}/{binding}" in _session_bindings(cluster), 30, "the observe binding")
    copy = Recreator(cluster, cluster.get("rolebinding", binding, "-n", AGENTS)).copy
    kubectl = tool("kubectl")
    assert kubectl is not None
    folder = tmp_path / "bin"
    folder.mkdir()
    mark = _late_kubectl(folder, kubectl, copy)
    path = tmp_path / "runbook.sh"
    path.write_text(script(), encoding="utf-8", newline="\n")
    done = subprocess.run(  # nosec B603 - bash on the runbook's blocks
        [_bash(), "-euo", "pipefail", path.as_posix()],
        env=_runbook_env(cluster, folder),
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert mark.exists(), "the binding was not put back"
    assert f"{AGENTS}/{binding}" in _session_bindings(cluster)  # it is there at the end
    assert done.returncode != 0, done.stdout + done.stderr
    assert binding in done.stderr
    assert "no session right is left" not in done.stdout
    assert "NOT complete" in done.stderr


def test_the_runbook_leaves_no_contain_right(
    cluster: Cluster, pods: Pods, restored: None, tmp_path: Path
) -> None:
    """ADR-015 item 7: a promoted session holds its contain Role and binding (made by the real
    granter, marked promoted) and the actuator has put the session's isolation policy and the
    quarantine label in place. The runbook deletes the contain Role and binding (printing what
    the Role named first), leaves the actuator no right on the pod, and leaves the containment
    in place, listed with the command that undoes it."""
    name = "it-runbook-contain"
    uid = pods.create(name)
    session_id = f"hs-{secrets.token_hex(8)}"
    expires = int(time.time()) + 3600
    isolate = isolation_name(session_id)
    try:
        with granter_sender(cluster) as sender:
            grant_contain(sender, session_id, name, uid, expires)
        admitted, error = create_as_actuator(cluster, isolation_policy(session_id))
        assert admitted, error
        labelled = cluster.kubectl(
            "label", "pod", name, "-n", AGENTS, f"bladerunner.io/quarantine={session_id}",
            f"--as={ACTUATOR}", check=False,
        )  # fmt: skip
        assert labelled.returncode == 0, labelled.stderr
        assert can_i(cluster, ACTUATOR, "patch", f"pod/{name}")
        assert f"{AGENTS}/{role_name(session_id, 'contain')}" in _session_roles(cluster)
        path = tmp_path / "runbook.sh"
        path.write_text(script(), encoding="utf-8", newline="\n")
        folder = tmp_path / "bin"
        folder.mkdir()
        done = subprocess.run(  # nosec B603 - bash on the runbook's blocks
            [_bash(), "-euo", "pipefail", path.as_posix()],
            env=_runbook_env(cluster, folder),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        assert "no session right is left" in done.stdout
        assert f"contain grant {role_name(session_id, 'contain')} in {AGENTS}" in done.stdout
        assert f'pod="{name}" pod-uid="{uid}"' in done.stdout
        assert f"left in place: isolation policy {isolate} in {AGENTS}" in done.stdout
        assert f"left in place: quarantined pod {name} in {AGENTS}" in done.stdout
        assert _session_bindings(cluster) == []
        assert _session_roles(cluster) == []
        for verb, target in [
            ("patch", f"pod/{name}"),
            ("delete", f"{CALICO_POLICIES}/{isolate}"),
            ("create", CALICO_POLICIES),
        ]:
            assert not can_i(cluster, ACTUATOR, verb, target), (verb, target)
        assert present(cluster, CALICO_POLICIES, isolate)  # containment is never undone
        pod = cluster.get("pod", name, "-n", AGENTS)
        assert pod["metadata"]["labels"]["bladerunner.io/quarantine"] == session_id
    finally:
        remove_session(cluster, session_id)


def _of_an_older_deployment(session_id: str, uid: str | None) -> dict[str, Any]:
    """A contain Role with a finalizer, whose target's uid no admission policy checked."""
    role = contain_role(
        session_id=session_id,
        namespace=AGENTS,
        scope=ContainScope(pod=Owner("agent-0", "0b5e7f9a-1111-4222-8333-944455556666")),
        expires_at=int(time.time()) + 3600,
    )
    role["metadata"]["finalizers"] = [STUCK]
    annotations = role["metadata"]["annotations"]
    if uid is None:
        del annotations["bladerunner.io/target-pod-uid"]
    else:
        annotations["bladerunner.io/target-pod-uid"] = uid
    return role


def test_what_a_finalizer_holds_is_let_go_by_the_command_that_the_runbook_prints(
    cluster: Cluster, restored: None, tmp_path: Path
) -> None:
    """R1-m2 of b15. The admission policies refuse a finalizer, so what has one is older than they
    are, and so may its uid be: hostile, or not there. The policies are in force when the runbook
    runs, and they take the change that its command makes."""
    sessions = [f"hs-{secrets.token_hex(8)}" for _ in range(3)]
    roles = [
        _of_an_older_deployment(sessions[0], HOSTILE_UID),
        _of_an_older_deployment(sessions[1], None),
    ]
    binding = session_binding(
        session_id=sessions[2],
        mode="contain",
        namespace=AGENTS,
        target_pod="agent-0",
        expires_at=int(time.time()) + 3600,
    )
    binding["metadata"]["finalizers"] = [STUCK]
    held = [
        *(("role", role["metadata"]["name"]) for role in roles),
        ("rolebinding", binding["metadata"]["name"]),
    ]
    probe = f"it-runbook-{secrets.token_hex(4)}"
    folder = tmp_path / "bin"
    folder.mkdir()
    path = tmp_path / "runbook.sh"
    path.write_text(script(), encoding="utf-8", newline="\n")

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # nosec B603 - bash on the runbook's blocks
            [_bash(), "-euo", "pipefail", path.as_posix()],
            env=_runbook_env(cluster, folder),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )

    try:
        with _without_binding(cluster, "bladerunner-session-role", _wildcard(probe)):
            for role in roles:
                made = cluster.create(role, as_user=GRANTER)
                assert made.returncode == 0, made.stderr
        assert cluster.create(_wildcard(probe)).returncode == 0
        with _without_binding(cluster, "bladerunner-session-rolebinding", _self_binding(probe)):
            made = cluster.create(binding, as_user=GRANTER)
            assert made.returncode == 0, made.stderr
        cluster.kubectl("delete", "role", probe, "-n", AGENTS)
        done = run()
        assert done.returncode != 0 and "NOT complete" in done.stderr, done.stdout
        assert "\x1b" not in done.stdout + done.stderr
        assert r'pod-uid="0b\x1b[2J\nagents br-hs-aaaaaaaaaaaaaaaa-contain pod=innocent"' in (
            done.stdout
        )
        for kind, name in held:
            said = re.search(
                rf"{kind} {name} in {AGENTS} is deleted, .* to let it go: (kubectl .*)",
                done.stderr,
            )
            assert said, done.stderr
            assert present(cluster, kind, name)
            _undo(cluster, folder, said[1])
            _until(lambda k=kind, n=name: not present(cluster, k, n), 30, f"{name} to go")
        again = run()
        assert again.returncode == 0, again.stdout + again.stderr
    finally:
        cluster.kubectl("delete", "role", probe, "-n", AGENTS, "--ignore-not-found")
        for kind, name in held:
            if present(cluster, kind, name):
                uid = {"bladerunner.io/target-pod-uid": "0"} if kind == "role" else {}
                patch = {"metadata": {"finalizers": None, "annotations": uid}}
                cluster.kubectl(
                    "patch", kind, name, "-n", AGENTS, "--type=merge", "-p", json.dumps(patch),
                    f"--as={GRANTER}", "--as-group=system:masters", check=False,
                )  # fmt: skip
                cluster.kubectl("delete", kind, name, "-n", AGENTS, "--ignore-not-found")


@pytest.fixture
def workloads(cluster: Cluster, restored: None) -> Iterator[None]:
    with contain_workloads(cluster):
        yield


def _undo(cluster: Cluster, folder: Path, command: str) -> None:
    """Run a command as the runbook printed it."""
    done = subprocess.run(  # nosec B603 - bash on the runbook's own printed command
        [_bash(), "-euo", "pipefail", "-c", command],
        env=_runbook_env(cluster, folder),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, (command, done.stderr)


def _resume_command(pod: str) -> str:
    """The runbook's own, in the form for an image with no ``kill``, with its variables set."""
    text = " ".join(RUNBOOK.read_text(encoding="utf-8").split())
    section = text[text.index("Processes left stopped by a suspend") :]
    found = re.search(
        r'`(kubectl -n "\$NS" exec "\$POD" -c "\$CONTAINER" --) kill -CONT -1`', section
    )
    script = re.search(r"`-- (python3 -c '[^`]*')`", section)
    assert found and script, section[:600]
    return f"NS={AGENTS} POD={pod} CONTAINER=agent; {found[1]} {script[1]} >/dev/null 2>&1"


def test_the_runbook_removes_contain_rights_and_lists_the_manual_revert(
    cluster: Cluster, hunt: Callable[..., Hunt], workloads: None, tmp_path: Path
) -> None:
    """K18. A real rung 1 is in place (pins, isolation, label, stopped processes) and whoever
    controls Bladerunner asks for contain again while the runbook runs: the Role and its binding
    come back while the controller's pod is there, and the binding twice more right after it was
    deleted. No right is left, the containment is whole, and the commands that the runbook printed
    undo it, the processes first and the network last."""
    found = hunt(suspend=True, checked=True)
    live = pod_of(cluster, SHARED)["metadata"]
    pod, uid = str(live["name"]), str(live["uid"])
    sessions: list[str] = []
    remakers: list[Recreator] = []
    try:
        session = found.promoted(pod, sessions)
        session_id = session.info.session_id
        result, _ = found.suspend(session, pod, uid)
        assert (result.ok, result.detail) == (True, "suspended_and_isolated"), result
        contained = {
            "label": session_id, "stoppers": [f"br-stop-{session_id}-1"],
            "paused": True, "hpa": True,
        }  # fmt: skip
        assert containment_of(cluster, SHARED, pod) == contained
        assert states(cluster, pod) == {"T"}
        right, isolate = role_name(session_id, "contain"), isolation_name(session_id)
        assert right == binding_name(session_id, "contain")
        remakers = [
            Recreator(cluster, cluster.get(kind, right, "-n", AGENTS))
            for kind in ("role", "rolebinding")
        ]
        kubectl = tool("kubectl")
        assert kubectl is not None
        folder = tmp_path / "bin"
        folder.mkdir()
        lingered = _lingering_kubectl(folder, kubectl, remakers[1].copy)
        for remaker in remakers:
            cluster.kubectl("delete", remaker.copy["kind"], right, "-n", AGENTS)
            remaker.start()
        _until(lambda: all(r.recreated for r in remakers), 30, "the contain right to come back")
        path = tmp_path / "runbook.sh"
        path.write_text(script(), encoding="utf-8", newline="\n")
        done = subprocess.run(  # nosec B603 - bash on the runbook's blocks
            [_bash(), "-euo", "pipefail", path.as_posix()],
            env=_runbook_env(cluster, folder),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        for remaker in remakers:
            remaker.stop()
        assert done.returncode == 0, done.stdout + done.stderr
        assert lingered.read_text(encoding="ascii").strip() == str(LINGER)
        # No right is left, whoever asked for it.
        assert "no session right is left" in done.stdout
        assert _session_bindings(cluster) == [] and _session_roles(cluster) == []
        for verb, target in [
            ("patch", f"pod/{pod}"),
            ("patch", f"deployment.apps/{SHARED}"),
            ("patch", f"horizontalpodautoscaler.autoscaling/{SHARED}"),
            ("delete", f"{CALICO_POLICIES}/{isolate}"),
            ("create", CALICO_POLICIES),
        ]:
            assert not can_i(cluster, ACTUATOR, verb, target), (verb, target)
        # The containment is as it was, and what the grant named is told, once at the end.
        assert containment_of(cluster, SHARED, pod) == contained
        assert states(cluster, pod) == {"T"}
        assert present(cluster, CALICO_POLICIES, isolate)
        last = done.stdout[done.stdout.index("the contain grants deleted named") :]
        (named,) = [line for line in last.splitlines() if line.startswith("contain grant ")]
        for key, value in [("pod", pod), ("pod-uid", uid), ("deployment", SHARED), ("hpa", SHARED)]:
            assert f'{key}="{value}"' in named.split(), named
        assert f"stopper br-stop-{session_id}-1 in pod {pod} in {AGENTS}" in last
        assert "not there: isolation policy" not in last
        undo = {
            line.split("left in place: ")[1].split(f" {name} ")[0]: line[
                line.index(": kubectl ") + 2 :
            ]
            for line in last.splitlines()
            for name in (isolate, pod, SHARED)
            if line.startswith("left in place: ")
            and "to undo" in line
            and f" {name} in {AGENTS}" in line
        }
        pins = [
            f"pin record bladerunner.io/pin-{session_id} on {kind}"
            for kind in ("deployments.apps", "horizontalpodautoscalers.autoscaling")
        ]
        held = ["paused Deployment", "pinned HPA"]
        # The pin records come before what they pinned (M1-D correction 1, item 5.1); each is
        # undone once the value it records is restored, so after the Deployment and the HPA.
        assert list(undo) == [*pins, *held, "quarantined pod", "isolation policy"], last
        assert "Flux hold" not in last
        order = [*held, *pins, "quarantined pod", "isolation policy"]
        # By hand, as "What stays in place" says: the agent wakes while its network is closed.
        plain = tmp_path / "plain"
        plain.mkdir()
        _undo(cluster, plain, _resume_command(pod))
        _until(lambda: "T" not in states(cluster, pod), 30, "the agent to run again")
        assert present(cluster, CALICO_POLICIES, isolate)
        for item in order:
            _undo(cluster, plain, undo[item])
        assert not present(cluster, CALICO_POLICIES, isolate)
        assert containment_of(cluster, SHARED, pod) == {
            **UNTOUCHED, "stoppers": contained["stoppers"],  # never removed from a pod
        }  # fmt: skip
        assert cluster.get("pod", pod, "-n", AGENTS)["metadata"]["uid"] == uid
    finally:
        for remaker in remakers:
            remaker.stop()
        for session_id in sessions:
            remove_session(cluster, session_id)
