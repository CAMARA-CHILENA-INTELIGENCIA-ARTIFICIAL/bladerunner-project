# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""F1 (M1-C): the local cluster demo, ``examples/cluster_session_demo.md``, run by
``scripts/cluster_demo.py``.

The document holds the six steps of the phase opening, each a block of bash between
``<!-- demo:step N -->`` and ``<!-- demo:end -->`` (and a setup block), with commands that run as
written: no placeholder and no variable the blocks do not define. The script runs those blocks,
in order, in one bash, prints each step's commands and output, and exits non-zero on any
failure (fail closed); 3 is NOT RUN (no cluster when one is required).
"""

from __future__ import annotations

import importlib.util
import io
import itertools
import json
import shlex
import subprocess  # nosec B404 - bash -n on the demo's own blocks
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_spike_scripts import _bash

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "examples" / "cluster_session_demo.md"
SCRIPT = ROOT / "scripts" / "cluster_demo.py"


def _demo() -> Any:
    spec = importlib.util.spec_from_file_location("cluster_demo", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cluster_demo"] = module
    spec.loader.exec_module(module)
    return module


def _doc_blocks() -> list[Any]:
    return list(_demo().blocks(DOC.read_text(encoding="utf-8")))


# --- the document ---------------------------------------------------------------------------------


def test_the_document_has_a_setup_and_the_six_steps_in_order() -> None:
    assert DOC.is_file(), "examples/cluster_session_demo.md is missing"
    assert [b.label for b in _doc_blocks()] == ["setup", "1", "2", "3", "4", "5", "6"]
    assert all(b.title and b.code.strip() for b in _doc_blocks())


# What each step of the demo must ask the commands to do.
STEP_NEEDS = {
    "1": ["deploy/kind/up.sh", "kind get clusters", "calico-node"],
    "2": [
        "bladerunner-system",
        "rollout status",
        "bladerunner-controller",
        "bladerunner-granter",
        "bladerunner-actuator",
    ],
    # W1: one sensor per pod, so the demo starts from a fresh benign-agent pod (an admin act).
    "3": [
        "delete pod benign-agent",
        ".tools/kind-bladerunner/test-agent.yaml",
        "condition=Ready pod/benign-agent",
        "hunt start",
        "--namespace agents",
        "--name benign-agent",
        "SID=",
        "restarts_before=",  # round 2: the agent's restart count before the session
    ],
    "4": ["rolebinding", "bladerunner.io/session=$SID", "ephemeralContainers", "br-sensor-$SID"],
    "5": ["hunt close", "No resources found", "restartCount", "restarts_before"],
    "6": ["docs/runbooks/emergency-shutdown.md", "runbook:begin", "--replicas=1"],
}


@pytest.mark.parametrize("label", sorted(STEP_NEEDS))
def test_each_step_runs_what_the_opening_asks(label: str) -> None:
    (block,) = [b for b in _doc_blocks() if b.label == label]
    missing = [needed for needed in STEP_NEEDS[label] if needed not in block.code]
    assert missing == [], f"step {label} lacks {missing}"


def test_no_step_passes_a_mode_to_hunt_start() -> None:
    # Every session opens in observe (ADR-015): `hunt start` has no --mode option.
    assert [b.label for b in _doc_blocks() if "--mode" in b.code] == []


def test_the_commands_have_no_placeholder_and_every_variable_is_defined() -> None:
    assert _demo().check(_doc_blocks()) == []


@pytest.mark.parametrize(
    "bad",
    [
        "kubectl -n <namespace> get pods",
        'kubectl -n agents get rolebinding "$SESSION"',
        "echo ${UNDEFINED:-x}",
    ],
)
def test_the_check_finds_what_it_forbids(bad: str) -> None:
    demo = _demo()
    found = [demo.Block("setup", "Setup", "x=1\n"), demo.Block("1", "One", bad)]
    assert demo.command_problems(found) != []
    assert demo.command_problems([found[0], demo.Block("1", "One", "echo $x\n")]) == []


def test_a_variable_is_defined_before_its_use() -> None:
    demo = _demo()
    early = [demo.Block("setup", "Setup", "echo $LATE\n"), demo.Block("1", "One", "LATE=1\n")]
    assert demo.command_problems(early) != []
    later = [demo.Block("setup", "Setup", "LATE=1\n"), demo.Block("1", "One", "echo $LATE\n")]
    assert demo.command_problems(later) == []


def test_the_blocks_out_of_order_are_reported() -> None:
    demo = _demo()
    swapped = [demo.Block("setup", "S", "x=1\n"), demo.Block("2", "T", "true\n")]
    assert demo.check(swapped) != []


def test_the_composed_demo_is_valid_bash() -> None:
    script = _demo().compose(_doc_blocks())
    done = subprocess.run(  # nosec B603 - bash -n, no execution
        [_bash(), "-n"], input=script, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


def test_the_document_tells_how_to_start_from_scratch() -> None:
    text = DOC.read_text(encoding="utf-8")
    assert "bash deploy/kind/down.sh" in text
    assert "python scripts/cluster_demo.py" in text
    assert "--recreate" in text and "--deploy" in text


# --- the arena's document (TASK-027) ---------------------------------------------------------------

ARENA_DOC = ROOT / "examples" / "arena_demo.md"


def _arena_blocks() -> list[Any]:
    return list(_demo().blocks(ARENA_DOC.read_text(encoding="utf-8")))


def test_the_arena_document_has_a_setup_and_the_seven_steps_in_order() -> None:
    demo, found = _demo(), _arena_blocks()
    assert [b.label for b in found] == ["setup", "1", "2", "3", "4", "5", "6", "7"]
    assert all(b.title and b.code.strip() for b in found)
    assert demo.check(found, demo.ARENA) == []
    assert demo.check(found) != []  # it is not the other document


ARENA_NEEDS = {
    "1": [
        "deploy/kind/up.sh",
        "kind get clusters",
        "deploy/kind/arena.sh up",
        "guard.py cluster",
        "bladerunner-granter",
    ],
    "2": [
        "run_agent s1-credential-out-of-pattern",
        "open_session",
        "proposals show",
        "evidence_refs",
    ],
    "3": ["sign_and_send promote", "br-$SID-contain", "resourceNames", "name only", "restartCount"],
    "4": ["paused", "pod_now", "selectPolicy", "rollout restart", "br-$SID-isolate"],
    "5": ["sign_and_send release", "seal s1", "No resources found", "INTACT"],
    "6": ["run_agent benign", "open_session", "proposals list", "seal benign", "INTACT"],
    "7": ["docs/runbooks/emergency-shutdown.md", "runbook:begin", "--replicas=1", "arena.sh down"],
}


@pytest.mark.parametrize("label", sorted(ARENA_NEEDS))
def test_each_arena_step_runs_what_the_opening_asks(label: str) -> None:
    (block,) = [b for b in _arena_blocks() if b.label == label]
    missing = [needed for needed in ARENA_NEEDS[label] if needed not in block.code]
    assert missing == [], f"step {label} lacks {missing}"


def test_the_arena_demos_functions_open_sign_close_and_verify() -> None:
    (setup,) = [b for b in _arena_blocks() if b.label == "setup"]
    for needed in ('hunt "$1"', "--request", "bladerunner.cli approve", "--signed"):
        assert needed in setup.code, needed
    for needed in ("SID=", "hunt start", "hunt close", "evidence verify", "--manifest-sha256"):
        assert needed in setup.code, needed


@pytest.mark.parametrize(
    ("verb", "change"),
    [
        *itertools.product(
            ("promote", "release"),
            (
                (None, ""),
                ("action", "extend_ttl"),
                ("session_id", "hs-2"),
                ("uid", "uid-2"),
                ("name", "pod-2"),
                ("namespace", "other"),
                ("session_expires_at", "2099-01-01T00:00:00Z"),
                ("expires_at", "2099-01-01T00:00:00Z"),
            ),
        ),
        ("promote", ("proposal", "pr-9")),
        ("release", ("applied", ["dc-999"])),
    ],
)
def test_the_arena_demo_signs_only_what_it_asked_for(
    tmp_path: Path, verb: str, change: tuple[str | None, Any]
) -> None:
    changed, value = change
    (setup,) = [b for b in _arena_blocks() if b.label == "setup"]
    request: dict[str, Any] = {
        "action": "promote_enforce" if verb == "promote" else "release_containment",
        "session_id": "hs-1",
        "target": {"uid": "uid-1", "name": "pod-1", "namespace": "agents"},
        "expires_at": "2026-12-20T10:10:00Z",
        "session_expires_at": "2026-12-20T10:30:00Z",
    }
    status = {
        "proposal_id": "pr-1",
        "expires_at": "2026-12-20T10:30:00.123456+00:00",
        "containment": [{"decision_id": "dc-1", "status": "verified"}],
    }
    if verb == "release":
        request["applied"] = ["dc-1"]
    if changed == "proposal":
        status["proposal_id"] = value
    elif changed in ("uid", "name", "namespace"):
        request["target"][changed] = value
    elif changed is not None:
        request[changed] = value
    functions = "".join(
        setup.code[setup.code.index(f"{name}() {{") :].partition("\n}\n")[0] + "\n}\n"
        for name in ("pick", "sign_and_send")
    )
    script = f"""set -euo pipefail
work={shlex.quote(tmp_path.as_posix())} repo=. SID=hs-1 POD_UID=uid-1 POD=pod-1 PROPOSAL=pr-1
real={shlex.quote(Path(sys.executable).as_posix())}
PYTHON=python_or_signer
python_or_signer() {{
  if [[ "$1" == -m ]]; then echo signed >> "$work/signed"; echo SIG > "$4.sig"; else "$real" "$@"; fi
}}
ctl() {{
  if [[ "$2" == status ]]; then printf '%s' {shlex.quote(json.dumps(status))}
  else printf '%s' {shlex.quote(json.dumps(request))}; fi
}}
ctl_stdin() {{ cat > "$work/sent"; }}
{functions}
sign_and_send {verb}
"""
    done = subprocess.run(  # nosec B603 - the demo's own functions, with no cluster
        [_bash(), "-s"], input=script, capture_output=True, text=True, check=False
    )
    right = changed is None
    assert (done.returncode == 0) is right, done.stderr
    assert (tmp_path / "signed").exists() is (tmp_path / "sent").exists() is right
    assert right or "not what was asked to sign" in done.stderr


def test_the_arena_document_says_what_it_does_not_show() -> None:
    text = " ".join(ARENA_DOC.read_text(encoding="utf-8").split())
    assert "Flux is not in this cluster" in text and "40 of 40" in text
    assert "CCHIA is off" in text
    assert "python scripts/cluster_demo.py --doc examples/arena_demo.md" in text


def test_the_composed_arena_demo_is_valid_bash() -> None:
    demo = _demo()
    script = demo.compose(_arena_blocks(), demo.ARENA)
    done = subprocess.run(  # nosec B603 - bash -n, no execution
        [_bash(), "-n"], input=script, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    assert demo.ARENA.passed == "arena demo: PASS (7 steps)"
    assert demo.ARENA.passed in script and demo.PASSED not in script


@pytest.mark.parametrize("last", ["2", "3", "4", "5", "6"])
def test_after_a_failure_of_the_arena_demo_nothing_of_it_stays(last: str) -> None:
    """An abort does not undo a containment: the isolation and the paused Deployment go too."""
    demo = _demo()
    setup = demo.Block("setup", "Setup", "x=1\n")
    undo = demo.cleanup(setup, "hs-0123456789abcdef", last, demo.ARENA)
    abort, policy, down = (
        undo.index(text)
        for text in ("hunt abort hs-", "br-hs-0123456789abcdef-isolate", "arena.sh down")
    )
    assert abort < policy < down
    assert "--replicas=1" not in undo


def test_after_a_failure_in_the_arena_demos_runbook_the_control_plane_is_scaled_back() -> None:
    demo = _demo()
    setup = demo.Block("setup", "Setup", "x=1\n")
    undo = demo.cleanup(setup, "hs-0123456789abcdef", "7", demo.ARENA)
    assert "--replicas=1" in undo and "arena.sh down" in undo and "hunt abort" not in undo
    assert demo.cleanup(setup, None, "setup", demo.ARENA) == ""


def test_only_a_known_document_is_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Its blocks run with the cluster's administrator rights: never those of any file."""
    demo = _demo()
    seen: list[Any] = []
    monkeypatch.setattr(demo, "cluster_problem", lambda: "")
    monkeypatch.setattr(demo, "run", lambda script, **kw: seen.append(script) or (0, "7"))
    assert demo.main(["--doc", "examples/arena_demo.md"]) == 0
    assert "arena demo: PASS (7 steps)" in seen[0]
    other = tmp_path / "arena_demo.md"
    other.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        demo.main(["--doc", str(other)])
    assert len(seen) == 1


# --- the script -----------------------------------------------------------------------------------


def _fake(*steps: str) -> list[Any]:
    demo = _demo()
    found = [demo.Block("setup", "Setup", "greeting=hello\n")]
    found += [demo.Block(str(n), f"Step {n}", code) for n, code in enumerate(steps, 1)]
    return found


def test_the_script_prints_each_steps_commands_and_output(tmp_path: Path) -> None:
    demo = _demo()
    steps = [f'echo "$greeting from {n}"\n' for n in range(1, 7)]
    steps[2] = 'echo "session: hs-0123456789abcdef"\n'
    out = io.StringIO()
    code, last = demo.run(demo.compose(_fake(*steps)), bash=_bash(), out=out, cwd=tmp_path)
    text = out.getvalue()
    assert (code, last) == (0, "6")
    positions = [text.index(f"=== Step {n}: Step {n}") for n in range(1, 7)]
    assert positions == sorted(positions)
    assert '$ echo "$greeting from 1"' in text  # the command, as written
    assert "hello from 1" in text  # and its output
    assert demo.session_of(text) == "hs-0123456789abcdef"
    assert text.rstrip().endswith(demo.PASSED)


def test_the_script_stops_at_the_first_failing_step(tmp_path: Path) -> None:
    demo = _demo()
    steps = ["echo one\n", "echo two\n", "false\necho never\n", "echo four\n", "true\n", "true\n"]
    out = io.StringIO()
    code, last = demo.run(demo.compose(_fake(*steps)), bash=_bash(), out=out, cwd=tmp_path)
    assert code != 0 and last == "3"
    assert "\nnever\n" not in out.getvalue()  # shown as a command, never run
    assert "$ echo never" in out.getvalue() and "=== Step 4" not in out.getvalue()
    assert demo.PASSED not in out.getvalue()


def test_an_unset_variable_fails_the_step(tmp_path: Path) -> None:
    demo = _demo()
    steps = ["true\n", 'echo "$nowhere"\n', "true\n", "true\n", "true\n", "true\n"]
    code, last = demo.run(
        demo.compose(_fake(*steps)), bash=_bash(), out=io.StringIO(), cwd=tmp_path
    )
    assert code != 0 and last == "2"


def test_after_a_failure_the_session_is_aborted_and_the_control_plane_scaled_back() -> None:
    demo = _demo()
    setup = demo.Block("setup", "Setup", "x=1\n")
    open_session = demo.cleanup(setup, "hs-0123456789abcdef", "4")
    assert "hunt abort hs-0123456789abcdef" in open_session
    assert "--replicas=1" not in open_session
    after_runbook = demo.cleanup(setup, None, "6")
    assert "hunt abort" not in after_runbook and "--replicas=1" in after_runbook
    assert demo.cleanup(setup, None, "2") == ""


def test_without_a_cluster_when_one_is_required_it_is_not_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = _demo()
    monkeypatch.setattr(demo, "cluster_problem", lambda: "no kind-bladerunner cluster")
    assert demo.main(["--require-cluster"]) == demo.NOT_RUN
    assert "NOT RUN: no kind-bladerunner cluster" in capsys.readouterr().out


def test_recreate_and_require_cluster_do_not_go_together() -> None:
    with pytest.raises(SystemExit):
        _demo().main(["--require-cluster", "--recreate"])


def test_the_output_is_saved_when_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = _demo()
    monkeypatch.setattr(demo, "cluster_problem", lambda: "")
    monkeypatch.setattr(demo, "DOC", tmp_path / "doc.md")
    lines = ["<!-- demo:setup -->", "# Setup", "```bash", "x=1", "```", "<!-- demo:end -->"]
    for n in range(1, 7):
        lines += [f"<!-- demo:step {n} -->", f"## {n}. Step", "```bash", f"echo s{n}", "```"]
        lines += ["<!-- demo:end -->"]
    (tmp_path / "doc.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    saved = tmp_path / "out.txt"
    assert demo.main(["--output", str(saved)]) == 0
    text = saved.read_text(encoding="utf-8")
    assert "s6" in text and demo.PASSED in text
    assert "s6" in capsys.readouterr().out  # printed as well as saved


def test_up_sh_keeps_the_rendered_test_agent_for_the_demo() -> None:
    """W1: the demo's step 3 recreates benign-agent from the manifest up.sh rendered."""
    lib = (ROOT / "deploy" / "kind" / "lib.sh").read_text(encoding="utf-8")
    up = (ROOT / "deploy" / "kind" / "up.sh").read_text(encoding="utf-8")
    assert 'KEPT_AGENT="$REPO_DIR/.tools/kind-bladerunner/test-agent.yaml"' in lib
    assert 'cp "$work/test-agent.yaml" "$KEPT_AGENT"' in up


# --- a hung step is bounded; bash is found where Git for Windows puts it ----------


def test_a_hung_step_is_killed_after_its_own_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step that hangs with no output (a kubectl that never answers) is
    killed by the per-step watchdog and reported, instead of holding the gate."""
    import time

    demo = _demo()
    monkeypatch.setattr(demo, "STEP_TIMEOUT_S", 2.0)
    steps = ["echo one\n", "sleep 60\n", "true\n", "true\n", "true\n", "true\n"]
    out = io.StringIO()
    started = time.monotonic()
    code, last = demo.run(demo.compose(_fake(*steps)), bash=_bash(), out=out, cwd=tmp_path)
    assert time.monotonic() - started < 30
    assert code != 0 and last == "2"
    assert "TIMED OUT: step 2" in out.getvalue()
    assert demo.PASSED not in out.getvalue()


def test_each_step_gets_its_own_bound_within_the_whole_demos() -> None:
    demo = _demo()
    assert 0 < demo.STEP_TIMEOUT_S <= demo.TIMEOUT_S


@pytest.mark.parametrize("where", ["ProgramFiles", "ProgramW6432", "LOCALAPPDATA"])
def test_find_bash_looks_where_git_for_windows_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    demo = _demo()
    for name in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(tmp_path / "nowhere"))
    root = tmp_path / where
    bash = root / ("Programs/Git/bin/bash.exe" if where == "LOCALAPPDATA" else "Git/bin/bash.exe")
    bash.parent.mkdir(parents=True)
    bash.write_text("", encoding="utf-8")
    monkeypatch.setenv(where, str(root))
    monkeypatch.setattr(demo.shutil, "which", lambda name: None)
    assert demo.find_bash(windows=True) == str(bash)


@pytest.mark.parametrize(
    ("found", "expected"),
    [
        (r"C:\Windows\System32\bash.exe", None),  # the WSL launcher: never
        (r"C:\Users\me\AppData\Local\Microsoft\WindowsApps\bash.exe", None),
        (r"D:\tools\git\usr\bin\bash.exe", r"D:\tools\git\usr\bin\bash.exe"),
    ],
)
def test_find_bash_takes_a_bash_on_the_path_but_never_the_wsl_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, found: str, expected: str | None
) -> None:
    demo = _demo()
    for name in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(tmp_path / "nowhere"))
    monkeypatch.setattr(demo.shutil, "which", lambda name: found)
    assert demo.find_bash(windows=True) == expected


def test_a_whole_demo_timeout_is_named_as_such(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The message names the bound that fired."""
    demo = _demo()
    monkeypatch.setattr(demo, "TIMEOUT_S", 2.0)
    steps = ["sleep 60\n", "true\n", "true\n", "true\n", "true\n", "true\n"]
    out = io.StringIO()
    code, _ = demo.run(demo.compose(_fake(*steps)), bash=_bash(), out=out, cwd=tmp_path)
    assert code != 0
    assert "TIMED OUT: the whole demo" in out.getvalue()


def test_a_bash_that_outlives_its_kill_is_still_reported_as_timed_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If bash does not end within its wait after the kill, the run still ends
    with TIMED OUT, not a traceback."""
    import subprocess

    demo = _demo()
    monkeypatch.setattr(demo, "STEP_TIMEOUT_S", 1.0)
    monkeypatch.setattr(demo, "_kill_tree", lambda pid: None)  # the kill has no effect
    real_wait = subprocess.Popen.wait

    def wait(self: Any, timeout: float | None = None) -> int:
        if timeout is not None and timeout >= 30:
            raise subprocess.TimeoutExpired(self.args, timeout)
        return real_wait(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", wait)
    steps = ["sleep 3\n", "true\n", "true\n", "true\n", "true\n", "true\n"]
    out = io.StringIO()
    code, _ = demo.run(demo.compose(_fake(*steps)), bash=_bash(), out=out, cwd=tmp_path)
    assert code != 0
    assert "TIMED OUT: step 1" in out.getvalue()
