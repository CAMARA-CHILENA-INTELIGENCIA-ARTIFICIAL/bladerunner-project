# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""C21: docs/runbooks/emergency-shutdown.md is run as written. Its blocks between
``<!-- runbook:begin -->`` and ``<!-- runbook:end -->`` are bash with kubectl only: no
``bladerunner`` command and no ``python``, which may be what is compromised or missing in an
emergency, and no placeholder but ``${BR_NS:-bladerunner-system}``."""

from __future__ import annotations

import re
import subprocess  # nosec B404 - bash -n on the runbook's own blocks
from pathlib import Path

import pytest

from tests.test_spike_scripts import _bash

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = ROOT / "docs" / "runbooks" / "emergency-shutdown.md"
BLOCK = re.compile(r"<!-- runbook:begin -->(.*?)<!-- runbook:end -->", re.DOTALL)
FENCE = re.compile(r"```bash\n(.*?)```", re.DOTALL)
# A word in command position: at the start of a line or after | ; & ( $( `then` `do` `else`.
COMMAND_START = r"(?:^|[|;&(]\s*|\b(?:then|do|else|if|while|until|!)\s+)"


def blocks(text: str | None = None) -> list[str]:
    """The bash of each runbook block, in order."""
    text = RUNBOOK.read_text(encoding="utf-8") if text is None else text
    found = []
    for block in BLOCK.findall(text.replace("\r\n", "\n")):
        fences = FENCE.findall(block)
        assert len(fences) == 1, "each runbook block holds one bash fence"
        found.append(fences[0])
    return found


def script(text: str | None = None) -> str:
    """The blocks as one script, as the test on the cluster runs them."""
    return "\n".join(blocks(text))


def problems(code: str) -> list[str]:
    found = []
    for number, line in enumerate(code.splitlines(), 1):
        stripped = line.split("#", 1)[0] if not line.lstrip().startswith("#") else ""
        if re.search(r"python", stripped, re.IGNORECASE):
            found.append(f"{number}: python")
        if re.search(COMMAND_START + r"bladerunner", stripped, re.MULTILINE):
            found.append(f"{number}: a bladerunner command")
        if re.search(r"<[A-Za-z][A-Za-z_ -]*>", stripped):
            found.append(f"{number}: a placeholder")
        for name in re.findall(r"\$\{?([A-Z][A-Z0-9_]*)", stripped):
            if name != "BR_NS":
                found.append(f"{number}: ${name}")
    return found


def test_the_runbook_has_blocks_of_bash() -> None:
    assert RUNBOOK.is_file(), "docs/runbooks/emergency-shutdown.md is missing"
    assert len(blocks()) >= 3


def test_the_blocks_run_no_bladerunner_command_and_no_python() -> None:
    assert problems(script()) == []


@pytest.mark.parametrize(
    "bad",
    [
        "bladerunner-ctl hunt abort x",
        "kubectl get pods | bladerunner status",
        "python -c 'print(1)'",
        "if python3 -V; then :; fi",
        "kubectl -n <namespace> get pods",
        'kubectl -n "$NAMESPACE" get pods',
    ],
)
def test_the_check_finds_what_it_forbids(bad: str) -> None:
    assert problems(bad) != []


def test_the_only_variable_given_from_outside_is_br_ns_with_its_default() -> None:
    code = script()
    assert 'BR_NS="${BR_NS:-bladerunner-system}"' in code
    assert code.index("BR_NS=") < code.index("$BR_NS") if "$BR_NS" in code else True


def test_it_scales_the_controller_granter_and_actuator_to_zero_and_waits() -> None:
    code = script()
    for name in ("bladerunner-controller", "bladerunner-granter", "bladerunner-actuator"):
        assert name in code
    assert "--replicas=0" in code
    assert "kubectl" in code and "wait" in code


def test_it_deletes_session_bindings_by_role_ref_in_every_namespace() -> None:
    code = script()
    assert "--all-namespaces" in code
    assert ".roleRef.name" in code
    assert "bladerunner-session-*" in code
    assert "delete rolebinding" in code
    assert not re.search(r"delete\s+(rolebindings?|rb)\b[^\n]*\s-l\b", code)  # not by label
    assert "bladerunner.io/session" not in code


def test_it_keeps_the_service_accounts_and_the_bootstrap_bindings() -> None:
    code = script()
    assert not re.search(r"delete\s+(serviceaccounts?|sa)\b", code)
    # A ClusterRoleBinding is deleted only when its roleRef is a session role (final review SR M6).
    for line in re.findall(r"^.*delete\s+clusterrolebindings?\b.*$", code, re.MULTILINE):
        assert '"$name"' in line and " -l" not in line, line


def test_it_deletes_session_cluster_role_bindings_by_role_ref() -> None:
    code = script()
    assert "get clusterrolebindings" in code
    assert "delete clusterrolebinding" in code


def test_it_verifies_with_can_i() -> None:
    code = script()
    assert "auth can-i" in code and "--list" in code
    for sa in ("bladerunner-controller", "bladerunner-actuator", "bladerunner-granter"):
        assert f"{sa}" in code[code.index("auth can-i") - 400 :], sa


def test_no_block_can_close_the_operators_shell() -> None:
    """Final review CR I3: pasted into an interactive shell, an ``exit`` closes it and loses
    ``BR_NS`` and the namespaces found. A failure sets ``failed``; the last block reports it."""
    code = script()
    assert not re.search(r"\bexit\b", code)
    assert not re.search(r"^\s*set\s+-", code, re.MULTILINE)
    assert "failed=0" in code


def test_the_bindings_go_before_any_wait_for_the_pods() -> None:
    """Final review CR I3 / SR M6: a pod stuck in Terminating (a lost node) must not keep the
    session bindings in place; the wait is bounded and never stops the run."""
    code = script()
    assert code.index("delete rolebinding") < code.index("wait --for=delete")
    wait = code[code.index("wait --for=delete") :].split("\n", 3)
    assert "--timeout=" in "\n".join(wait[:3])
    assert "|| true" in "\n".join(wait[:3])


def test_it_says_to_rotate_the_order_keys() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    after = text[text.index("## After the shutdown") :]
    assert "K_act" in after and "K_grant" in after and "otate" in after


FAKE_KUBECTL = """#!/usr/bin/env bash
# A kubectl for the runbook's blocks: one session RoleBinding and one session ClusterRoleBinding,
# listed until deleted, and an actuator pod that never leaves Terminating.
state='{state}'
echo "$*" >> "$state/calls"
case "$*" in
  *api-resources*) exit 0 ;;
  *"scale deployment"*) exit 0 ;;
  *"get rolebindings --all-namespaces"*)
    [[ -e "$state/rb-gone" ]] || echo "agents br-hs-1-observe bladerunner-session-observe"
    [[ -e "$state/cchia-rb-gone" ]] || echo "agents br-hs-0123456789abcdef-cchia br-hs-0123456789abcdef-cchia"
    echo "agents keep-me view"; exit 0 ;;
  *"delete rolebinding br-hs-0123456789abcdef-cchia"*) touch "$state/cchia-rb-gone"; exit 0 ;;
  *"delete rolebinding br-hs-1-observe"*) touch "$state/rb-gone"; exit 0 ;;
  *"get roles --all-namespaces"*"target-pod"*)
    echo "agents br-hs-0123456789abcdef-contain pod=agent-0 pod-uid=0b5e7f9a replicaset=web-7d9f deployment=web hpa=web-hpa isolation-policy=br-hs-0123456789abcdef-isolate"
    echo "agents br-hs-0123456789abcdef-observe pod=agent-0 pod-uid= replicaset= deployment= hpa= isolation-policy="
    echo "agents bladerunner-granter pod= pod-uid= replicaset= deployment= hpa= isolation-policy="
    exit 0 ;;
  *"get pods --all-namespaces"*) echo "agents agent-0 hs-0123456789abcdef"; exit 0 ;;
  *"get deployments.apps --all-namespaces"*) echo "agents web"; exit 0 ;;
  *"get horizontalpodautoscalers.autoscaling --all-namespaces"*) echo "agents web-hpa"; exit 0 ;;
  *"get roles --all-namespaces"*)
    [[ -e "$state/role-gone" ]] || echo "agents br-hs-0123456789abcdef-observe"
    [[ -e "$state/contain-gone" ]] || echo "agents br-hs-0123456789abcdef-contain"
    [[ -e "$state/cchia-gone" ]] || echo "agents br-hs-0123456789abcdef-cchia"
    echo "agents bladerunner-granter"; exit 0 ;;
  *"delete role br-hs-0123456789abcdef-observe"*) touch "$state/role-gone"; exit 0 ;;
  *"delete role br-hs-0123456789abcdef-contain"*) touch "$state/contain-gone"; exit 0 ;;
  *"delete role br-hs-0123456789abcdef-cchia"*) touch "$state/cchia-gone"; exit 0 ;;
  *"get networkpolicies.crd.projectcalico.org --all-namespaces"*)
    echo "agents br-hs-0123456789abcdef-isolate"; echo "agents allow-dns"; exit 0 ;;
  *"get clusterrolebindings"*)
    [[ -e "$state/crb-gone" ]] || echo "br-wide bladerunner-session-contain"
    echo "cluster-admin cluster-admin"; exit 0 ;;
  *"delete clusterrolebinding br-wide"*) touch "$state/crb-gone"; exit 0 ;;
  *"wait --for=delete"*) exit 1 ;;
  *"auth can-i --list"*) echo "Resources Verbs"; exit 0 ;;
  *"auth can-i"*) echo "no"; exit 1 ;;
  *"get pods"*) echo "pod/bladerunner-actuator-0"; exit 0 ;;
  *"get namespaces"*) echo "agents default"; exit 0 ;;
  *) echo "unexpected: $*" >&2; exit 3 ;;
esac
"""


def _run_with_fake_kubectl(
    tmp_path: Path, *options: str
) -> tuple[subprocess.CompletedProcess[str], str]:
    import os

    state = tmp_path / "state"
    state.mkdir()
    (state / "calls").write_text("", encoding="utf-8")
    folder = tmp_path / "bin"
    folder.mkdir()
    fake = folder / "kubectl"
    fake.write_text(FAKE_KUBECTL.format(state=state.as_posix()), encoding="utf-8", newline="\n")
    fake.chmod(0o755)
    runbook = tmp_path / "runbook.sh"
    runbook.write_text(script(), encoding="utf-8", newline="\n")
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([str(folder), env.get("PATH", "")])
    env.pop("BR_NS", None)
    done = subprocess.run(  # nosec B603 - bash on the runbook's blocks, fixed argv
        [_bash(), *options, runbook.as_posix()],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return done, (state / "calls").read_text(encoding="utf-8")


def test_a_pod_stuck_terminating_still_leads_to_the_deletion_and_fails_at_the_end(
    tmp_path: Path,
) -> None:
    done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    assert "delete rolebinding br-hs-1-observe" in calls
    assert "delete clusterrolebinding br-wide" in calls
    assert "delete role br-hs-0123456789abcdef-observe" in calls  # E5: the session Roles too
    assert "delete role bladerunner-granter" not in calls
    assert "keep-me" not in calls and "delete clusterrolebinding cluster-admin" not in calls
    assert calls.index("delete rolebinding") < calls.index("wait --for=delete")
    assert "bladerunner-actuator-0" in done.stderr  # reported as still terminating
    assert "no session right is left" in done.stdout
    assert done.returncode != 0, "a pod still terminating fails the run, at its end"


def test_the_blocks_pasted_into_an_interactive_shell_keep_it_open(tmp_path: Path) -> None:
    """Run as ``bash`` without ``-e``, as a pasted shell would: it reaches its last line."""
    marker = "the shell is still open"
    runbook_with_marker = script() + f"\necho '{marker}'\n"
    import os

    state = tmp_path / "state"
    state.mkdir()
    (state / "calls").write_text("", encoding="utf-8")
    folder = tmp_path / "bin"
    folder.mkdir()
    fake = folder / "kubectl"
    fake.write_text(FAKE_KUBECTL.format(state=state.as_posix()), encoding="utf-8", newline="\n")
    fake.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([str(folder), env.get("PATH", "")])
    done = subprocess.run(  # nosec B603 - bash reading the runbook's blocks from stdin
        [_bash()],
        input=runbook_with_marker,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert marker in done.stdout, done.stderr


def test_it_says_that_an_abort_or_a_shutdown_does_not_revert_containment() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert "does not revert" in text and "containment" in text


def test_the_blocks_are_valid_bash() -> None:
    done = subprocess.run(  # nosec B603 - bash -n, no shell
        [_bash(), "-n"], input=script(), capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


# --- only the reserved session names are deleted -----------------------------------


def test_only_the_reserved_session_role_shape_is_deleted(tmp_path: Path) -> None:
    """A Role or a binding whose name only looks like a session's
    (``br-hs-*-observe`` as a glob) is someone else's: it is never deleted. The runbook takes
    ``^br-hs-[0-9a-f]{16}-observe$`` only."""
    global FAKE_KUBECTL
    wider = FAKE_KUBECTL.replace(
        'echo "agents bladerunner-granter"; exit 0 ;;',
        'echo "agents bladerunner-granter"; echo "agents br-hs-my-app-observe";'
        ' echo "agents br-hs-0123456789abcdef-x-observe"; exit 0 ;;',
    ).replace(
        'echo "agents keep-me view"; exit 0 ;;',
        'echo "agents keep-me view"; echo "agents app-rb br-hs-my-app-observe"; exit 0 ;;',
    )
    assert wider != FAKE_KUBECTL
    saved, FAKE_KUBECTL = FAKE_KUBECTL, wider
    try:
        done, calls = _run_with_fake_kubectl(tmp_path, "-uo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "delete role br-hs-0123456789abcdef-observe" in calls
    assert "delete role br-hs-my-app-observe" not in calls
    assert "delete role br-hs-0123456789abcdef-x-observe" not in calls
    assert "delete rolebinding app-rb" not in calls
    assert "unexpected" not in done.stderr


def test_the_runbook_names_no_wider_session_glob() -> None:
    code = script()
    assert "br-hs-*" not in code
    assert "^br-hs-[0-9a-f]{16}-(observe|contain|cchia)$" in code


# --- ADR-017 item 2: CCHIA's Role and binding are a session's too -------------------------------

CCHIA_ACCOUNT = "--as=system:serviceaccount:bladerunner-system:bladerunner-cchia"


def test_the_runbook_removes_the_cchia_roles(tmp_path: Path) -> None:
    done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    assert "delete rolebinding br-hs-0123456789abcdef-cchia" in calls
    assert "delete role br-hs-0123456789abcdef-cchia" in calls
    assert "no session right is left" in done.stdout
    assert "unexpected" not in done.stderr


def test_the_runbook_checks_that_cchias_account_reads_nothing(tmp_path: Path) -> None:
    """Only that account holds nothing at rest: the controller and the granter read pods."""
    _, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    for right in ("list pods", "list roles.rbac.authorization.k8s.io"):
        asked = [line for line in calls.splitlines() if f"auth can-i {right} " in line]
        assert asked and all(CCHIA_ACCOUNT in line for line in asked), right


def test_a_read_left_to_cchias_account_fails_the_run(tmp_path: Path) -> None:
    """The ``bladerunner-cchia-read`` Role of an older deployment, which no apply prunes."""
    global FAKE_KUBECTL
    stale = FAKE_KUBECTL.replace(
        '  *"auth can-i"*) echo "no"; exit 1 ;;',
        '  *"auth can-i list pods"*) echo "yes"; exit 0 ;;\n  *"auth can-i"*) echo "no"; exit 1 ;;',
    )
    assert stale != FAKE_KUBECTL
    saved, FAKE_KUBECTL = FAKE_KUBECTL, stale
    try:
        done, _ = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "bladerunner-cchia may still list pods in agents" in done.stderr
    assert done.returncode != 0


# --- ADR-015 item 7: the contain Role goes, the containment stays -------------------------------


def test_the_runbook_deletes_contain_roles(tmp_path: Path) -> None:
    done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    assert "delete role br-hs-0123456789abcdef-contain" in calls
    assert "delete role br-hs-0123456789abcdef-observe" in calls
    assert "unexpected" not in done.stderr


def test_the_runbook_keeps_isolation_policies(tmp_path: Path) -> None:
    """The isolation policy is containment, not a right: it is listed, read only, with the
    command that removes it, and never deleted; neither is any other containment."""
    code = script()
    # The commands that undo a containment are printed for a person, never run.
    run = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("echo "))
    assert not re.search(r"delete\s+networkpolic", run, re.IGNORECASE)
    assert not re.search(r"kubectl[^\n]*\b(label|annotate|patch)\b[^\n]*\bpods?\b", run)
    assert not re.search(r"kubectl[^\n]*\bpatch\b[^\n]*horizontalpodautoscaler", run)
    assert "rollout resume" not in run and "SIGCONT" not in code
    done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    assert "get networkpolicies.crd.projectcalico.org --all-namespaces" in calls
    executed = "\n".join(line for line in calls.splitlines() if "auth can-i" not in line)
    for undo in ("delete networkpolic", "label pod", "rollout resume", "patch horizontal"):
        assert undo not in executed, undo
    assert "br-hs-0123456789abcdef-isolate" in done.stdout  # named as left in place
    assert "allow-dns" not in done.stdout


def test_a_cluster_without_calico_still_completes_the_run(tmp_path: Path) -> None:
    """Listing the isolation policies is information: a cluster without the Calico CRD (the
    list fails) does not fail the shutdown."""
    global FAKE_KUBECTL
    clean = (
        FAKE_KUBECTL.replace('*"wait --for=delete"*) exit 1 ;;', '*"wait --for=delete"*) exit 0 ;;')
        .replace(
            '*"get pods"*) echo "pod/bladerunner-actuator-0"; exit 0 ;;', '*"get pods"*) exit 0 ;;'
        )
        .replace(
            'echo "agents br-hs-0123456789abcdef-isolate"; echo "agents allow-dns"; exit 0 ;;',
            'echo "error: the server doesn\'t have a resource type" >&2; exit 1 ;;',
        )
    )
    saved, FAKE_KUBECTL = FAKE_KUBECTL, clean
    try:
        done, _ = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "the emergency shutdown is complete" in done.stdout, done.stdout + done.stderr
    assert done.returncode == 0


def test_the_runbook_lists_what_stays_in_place_with_its_manual_command() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    section = text[text.index("## What stays in place") : text.index("## After the shutdown")]
    for needle in [
        "br-<session>-isolate",
        "kubectl -n",
        "delete networkpolicies.crd.projectcalico.org",
        "bladerunner.io/quarantine-",
        "--as-group=system:masters",
        "rollout resume",
        '"selectPolicy":"Max"',
        "kustomize.toolkit.fluxcd.io/reconcile",
        "SIGCONT",
    ]:
        assert needle in section, needle
    # The actuator never writes the deletion cost or the HPA's bounds: nothing to undo there.
    assert "pod-deletion-cost" not in section and "minReplicas" not in section


def test_the_runbook_resumes_stopped_processes_without_a_debug_container() -> None:
    """Lb8 security I2: after the shutdown no session exists, and a debug container in a
    restricted namespace cannot run as root to signal another uid; the runbook resumes with an
    ``exec`` in the agent's own container (its uid), or deletes the pod, and warns."""
    text = RUNBOOK.read_text(encoding="utf-8")
    section = text[text.index("## What stays in place") : text.index("## After the shutdown")]
    line = section[section.index("Processes left stopped") :]
    line = line[: line.index("\n- ")] if "\n- " in line else line
    assert "debug container" not in line
    assert "exec" in line and "kill -CONT -1" in line
    assert "delete pod" in line
    assert "isolat" in line  # resumed while still isolated: the network is undone last


def test_the_runbook_says_the_resume_runs_the_suspects_own_binary() -> None:
    """Lb8 security re-review 1: ``kill`` or ``python3`` come from the suspect's filesystem, which
    it may have replaced before it was stopped. Their output is hostile and never shown raw, their
    success proves nothing (the processes' state is read from outside), and deleting the pod is
    the clean way when the image is not trusted; a stopper that never started may start later."""
    text = RUNBOOK.read_text(encoding="utf-8")
    section = text[text.index("## What stays in place") : text.index("## After the shutdown")]
    line = section[section.index("Processes left stopped") :]
    line = line[: line.index("\n- ")] if "\n- " in line else line
    flat = " ".join(line.split())
    assert "replaced" in flat
    assert ">/dev/null" in flat and "cat -v" in flat
    assert "proves nothing" in flat and "from outside" in flat
    assert "not trusted" in flat and "delete the pod" in flat
    assert "never started" in flat


def test_the_runbook_prints_what_each_contain_grant_named_before_deleting_it(
    tmp_path: Path,
) -> None:
    """The contain Role is the last place that names the objects a contain grant touched once
    the controller and its evidence are gone: step 3 prints its annotations (read only) before
    deleting it, and step 5 prints them again."""
    done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    named = (
        "contain grant br-hs-0123456789abcdef-contain in agents: pod=agent-0 pod-uid=0b5e7f9a"
        " replicaset=web-7d9f deployment=web hpa=web-hpa"
        " isolation-policy=br-hs-0123456789abcdef-isolate"
    )
    assert done.stdout.count(named) == 2, done.stdout
    assert "bladerunner-granter pod=" not in done.stdout  # only the contain Roles
    assert "br-hs-0123456789abcdef-observe pod=" not in done.stdout
    read = calls.index("target-pod")
    assert read < calls.index("delete role br-hs-0123456789abcdef-contain")


def test_a_contain_grant_made_again_while_it_runs_is_named_too(tmp_path: Path) -> None:
    """A process that still runs may ask for contain again, on another pod, after step 3 read the
    Roles: each pass reads them before it deletes, so what the new one named is not lost."""
    global FAKE_KUBECTL
    again = FAKE_KUBECTL.replace(
        '*"wait --for=delete"*) exit 1 ;;', '*"wait --for=delete"*) touch "$state/again"; exit 1 ;;'
    ).replace(
        '  *"get roles --all-namespaces"*"target-pod"*)\n',
        '  *"get roles --all-namespaces"*"target-pod"*)\n'
        '    [[ ! -e "$state/again" ]] || echo "agents br-hs-fedcba9876543210-contain pod=agent-9'
        ' pod-uid=77 replicaset= deployment= hpa= isolation-policy="\n',
    )
    again = again.replace(
        '    echo "agents bladerunner-granter"; exit 0 ;;',
        '    [[ ! -e "$state/again" || -e "$state/again-gone" ]] ||'
        ' echo "agents br-hs-fedcba9876543210-contain"\n'
        '    echo "agents bladerunner-granter"; exit 0 ;;\n'
        '  *"delete role br-hs-fedcba9876543210-contain"*) touch "$state/again-gone"; exit 0 ;;',
    )
    assert again.count("br-hs-fedcba9876543210-contain") == 3
    saved, FAKE_KUBECTL = FAKE_KUBECTL, again
    try:
        done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "delete role br-hs-fedcba9876543210-contain" in calls
    last = done.stdout[done.stdout.index("the contain grants deleted") :]
    assert "contain grant br-hs-fedcba9876543210-contain in agents: pod=agent-9 pod-uid=77" in last
    assert last.count("contain grant br-hs-0123456789abcdef-contain in agents") == 1


def test_the_last_step_lists_the_containment_left_with_the_command_that_undoes_it(
    tmp_path: Path,
) -> None:
    done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    assert "get pods --all-namespaces -l bladerunner.io/quarantine" in calls
    assert "get deployments.apps --all-namespaces" in calls
    assert "get horizontalpodautoscalers.autoscaling --all-namespaces" in calls
    out = done.stdout
    assert "quarantined pod agent-0 in agents (session hs-0123456789abcdef)" in out
    assert (
        "kubectl -n agents label pod agent-0 bladerunner.io/quarantine- "
        "--as=bladerunner-release --as-group=system:masters"
    ) in out
    assert "paused Deployment web in agents" in out
    assert "kubectl -n agents rollout resume deployment web" in out
    assert "pinned HPA web-hpa in agents" in out
    assert (
        "kubectl -n agents patch horizontalpodautoscalers.autoscaling web-hpa --type=merge -p"
        """ '{"spec":{"behavior":{"scaleUp":{"selectPolicy":"Max"},"""
        """"scaleDown":{"selectPolicy":"Max"}}}}'"""
    ) in out
    assert "kubectl -n agents delete networkpolicies.crd.projectcalico.org" in out


def test_a_containment_listing_that_fails_prints_its_error(tmp_path: Path) -> None:
    """A failed listing of what stays in place is named with kubectl's own error, never read as
    an empty list (and, being information, it does not fail the shutdown)."""
    global FAKE_KUBECTL
    failing = FAKE_KUBECTL.replace(
        '*"get deployments.apps --all-namespaces"*) echo "agents web"; exit 0 ;;',
        '*"get deployments.apps --all-namespaces"*) echo "error: forbidden: list deployments"'
        " >&2; exit 1 ;;",
    ).replace(
        'echo "agents br-hs-0123456789abcdef-isolate"; echo "agents allow-dns"; exit 0 ;;',
        'echo "error: the server doesn\'t have a resource type" >&2; exit 1 ;;',
    )
    saved, FAKE_KUBECTL = FAKE_KUBECTL, failing
    try:
        done, _ = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "could not list the paused Deployments: error: forbidden: list deployments" in (
        done.stderr
    )
    assert "could not list the isolation policies: error: the server doesn't have" in done.stderr
    assert "paused Deployment web" not in done.stdout


def test_the_last_check_asks_can_i_for_the_actuators_contain_rights() -> None:
    code = script()
    last = code[code.index("still=0") :]
    for right in (
        '"patch pods"',
        '"patch deployments.apps"',
        '"create networkpolicies.crd.projectcalico.org"',
    ):
        assert right in last, right


# --- the last check finds a session object, not only a right ----


def test_a_session_binding_back_after_step_4_fails_the_last_check(tmp_path: Path) -> None:
    """Security I2: since TASK-014 an observe right is a Role whose rules name the target pod
    (``resourceNames``), and ``kubectl auth can-i`` without a resource name never matches it.
    Step 5 lists the session objects again, read only: one that came back after step 4 (here,
    a binding put back while step 5 runs) fails the run, and no "no session right" is said."""
    global FAKE_KUBECTL
    back = (
        FAKE_KUBECTL.replace(
            '[[ -e "$state/rb-gone" ]] || echo "agents br-hs-1-observe bladerunner-session-observe"',
            'if [[ ! -e "$state/rb-gone" || -e "$state/back" ]]; then'
            ' echo "agents br-hs-2-observe br-hs-0123456789abcdef-observe"; fi',
        )
        .replace(
            '*"auth can-i --list"*) echo "Resources Verbs"; exit 0 ;;',
            '*"auth can-i --list"*) touch "$state/back"; echo "Resources Verbs"; exit 0 ;;',
        )
        .replace('*"wait --for=delete"*) exit 1 ;;', '*"wait --for=delete"*) exit 0 ;;')
        .replace(
            '*"get pods"*) echo "pod/bladerunner-actuator-0"; exit 0 ;;', '*"get pods"*) exit 0 ;;'
        )
        .replace(
            '*"delete rolebinding br-hs-1-observe"*)', '*"delete rolebinding br-hs-2-observe"*)'
        )
    )
    assert back.count("$state/back") == 2
    saved, FAKE_KUBECTL = FAKE_KUBECTL, back
    try:
        done, calls = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "delete rolebinding br-hs-2-observe" in calls
    assert "br-hs-2-observe" in done.stderr  # named in the last check
    assert "no session right is left" not in done.stdout
    assert "NOT complete" in done.stderr
    assert done.returncode != 0


def test_with_nothing_left_the_last_check_passes(tmp_path: Path) -> None:
    global FAKE_KUBECTL
    clean = FAKE_KUBECTL.replace(
        '*"wait --for=delete"*) exit 1 ;;', '*"wait --for=delete"*) exit 0 ;;'
    ).replace(
        '*"get pods"*) echo "pod/bladerunner-actuator-0"; exit 0 ;;', '*"get pods"*) exit 0 ;;'
    )
    saved, FAKE_KUBECTL = FAKE_KUBECTL, clean
    try:
        done, _ = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "no session right is left" in done.stdout
    assert "the emergency shutdown is complete" in done.stdout
    assert done.returncode == 0, done.stderr


# --- a failed listing is never read as "nothing left" -------

UNREACHABLE = (
    'echo "Error from server (ServiceUnavailable): the server is currently unable to handle'
    ' the request" >&2; exit 1 ;;'
)


@pytest.mark.parametrize(
    "case",
    [
        '*"get rolebindings --all-namespaces"*',
        '*"get clusterrolebindings"*',
        '*"get roles --all-namespaces"*',
        '*"get namespaces"*',
        '*"auth can-i"*',
    ],
)
def test_a_listing_that_fails_at_the_last_check_fails_the_run(tmp_path: Path, case: str) -> None:
    """Steps 1 to 4 succeed; at step 5 (after the first ``can-i --list``) one kubectl call
    answers that the server cannot handle the request. The run must not say that no session
    right is left, and must end NOT complete with a failure status."""
    global FAKE_KUBECTL
    clean = FAKE_KUBECTL.replace(
        '*"wait --for=delete"*) exit 1 ;;', '*"wait --for=delete"*) exit 0 ;;'
    ).replace(
        '*"get pods"*) echo "pod/bladerunner-actuator-0"; exit 0 ;;', '*"get pods"*) exit 0 ;;'
    )
    failing = clean.replace(
        'case "$*" in\n',
        'if [[ -e "$state/step5" ]]; then case "$*" in '
        + case
        + ") "
        + UNREACHABLE
        + " esac; fi\n"
        + '[[ " $* " == *" auth can-i --list "* ]] && touch "$state/step5"\n'
        + 'case "$*" in\n',
        1,
    )
    assert failing != clean
    saved, FAKE_KUBECTL = FAKE_KUBECTL, failing
    try:
        done, _ = _run_with_fake_kubectl(tmp_path, "-euo", "pipefail")
    finally:
        FAKE_KUBECTL = saved
    assert "no session right is left" not in done.stdout, done.stdout
    assert "NOT complete" in done.stderr, done.stdout + done.stderr
    assert done.returncode != 0
