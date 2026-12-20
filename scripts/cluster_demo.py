# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The demos on the local cluster: run ``examples/cluster_session_demo.md`` (six steps), or with
``--doc examples/arena_demo.md`` the arena's (TASK-027, seven steps).

A document holds a setup block and its steps, each a block of bash
between ``<!-- demo:setup -->`` or ``<!-- demo:step N -->`` and ``<!-- demo:end -->``. This
script runs them as written, in order, in one bash (Git Bash on Windows, bash on Linux and WSL)
with ``set -euo pipefail``, and prints each step's commands and then their output. It stops at
the first command that fails and exits non-zero (fail closed): after a failure it aborts the
demo's session if one was opened and scales the control plane back up if the runbook ran. After
the arena's it also deletes the session's isolation policy and takes the arena down.

Exit codes: 0 every step passed; 1 a step failed; 3 NOT RUN (``--require-cluster`` and no
reachable ``kind-bladerunner``, or no bash). The gate (``scripts/verify.py
--require-integration``) runs it with ``--require-cluster``, so it never creates a cluster.

Options:

* ``--doc FILE``: which document, one of those two and no other: its blocks run as the cluster's
  administrator.
* ``--deploy``: run ``bash deploy/kind/up.sh`` first (rebuild and redeploy an existing cluster).
* ``--recreate``: delete ``kind-bladerunner`` (``bash deploy/kind/down.sh``) and create it again
  from scratch. Nothing is ever deleted without it.
* ``--require-cluster``: NOT RUN, instead of creating the cluster, if it is not there.
* ``--output FILE``: also write the whole output to ``FILE``.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import os
import re
import shlex
import shutil
import subprocess  # nosec B404 - runs bash on the repository's own demo blocks
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "examples" / "cluster_session_demo.md"
STEPS = ("1", "2", "3", "4", "5", "6")
FAILED = 1
NOT_RUN = 3
TIMEOUT_S = 1800  # the whole demo; each kubectl wait has its own, shorter timeout
STEP_TIMEOUT_S = 900.0  # one step (the setup's redeploy is the longest): a hung one is killed
CALICO_POLICIES = "networkpolicies.crd.projectcalico.org"
DEPLOYMENTS = ("bladerunner-controller", "bladerunner-granter", "bladerunner-actuator")


@dataclass(frozen=True)
class Document:
    """A demo: its steps, and those in which its session may be open. ``arena``: it mounts the
    arena, and a failure may leave a containment, which an abort does not undo."""

    path: Path
    name: str
    steps: tuple[str, ...]
    in_session: tuple[str, ...]
    arena: bool = False

    @property
    def passed(self) -> str:
        return f"{self.name}: PASS ({len(self.steps)} steps)"


CLUSTER = Document(DOC, "cluster demo", STEPS, ("3", "4", "5"))
ARENA = Document(
    ROOT / "examples" / "arena_demo.md",
    "arena demo",
    ("1", "2", "3", "4", "5", "6", "7"),
    ("2", "3", "4", "5", "6"),
    arena=True,
)
PASSED = CLUSTER.passed

_REGION = re.compile(r"<!-- demo:(setup|step (\d+)) -->(.*?)<!-- demo:end -->", re.DOTALL)
_FENCE = re.compile(r"```bash\n(.*?)```", re.DOTALL)
_HEADING = re.compile(r"^#+\s*(.+?)\s*$", re.MULTILINE)
_SESSION = re.compile(r"^session: (hs-[0-9a-f]{16})\s*$", re.MULTILINE)
_BANNER = re.compile(r"^=== (Setup|Prelude|Step (\d+)):")
# A word in command position that is assigned (``name=``), a loop variable or a ``read`` target.
_ASSIGN = re.compile(r"(?:^|[\s;&|(])(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]*)\+?=")
_FOR = re.compile(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b")
_READ = re.compile(r"\bread\s+(?:-[a-zA-Z]+\s+)*((?:[A-Za-z_][A-Za-z0-9_]*\s*)+)")
_USE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
_PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z_ -]*>")
_BUILTIN = frozenset({"PATH", "PWD", "HOME"})
_END = "BR_DEMO_COMMANDS"


class Writer(Protocol):
    def write(self, text: str, /) -> object: ...

    def flush(self) -> object: ...


@dataclass(frozen=True)
class Block:
    """One block of the document: ``label`` is ``setup`` or the step's number."""

    label: str
    title: str
    code: str


def blocks(text: str) -> list[Block]:
    """The document's blocks, in the document's order."""
    found = []
    for match in _REGION.finditer(text.replace("\r\n", "\n")):
        region = match[3]
        fences = _FENCE.findall(region)
        if len(fences) != 1:
            raise ValueError(f"demo block {match[1]!r} must hold exactly one bash fence")
        heading = _HEADING.search(region)
        title = heading[1] if heading else ""
        found.append(Block(match[2] or "setup", title, fences[0]))
    return found


def _code_lines(code: str) -> list[str]:
    """Each line without its comment (a ``#`` at the start of a word)."""
    return [re.split(r"(?:^|\s)#", line, maxsplit=1)[0] for line in code.splitlines()]


def _defined(code: str) -> set[str]:
    names: set[str] = set()
    for line in _code_lines(code):
        names.update(_ASSIGN.findall(line))
        names.update(_FOR.findall(line))
        for targets in _READ.findall(line):
            names.update(targets.split())
    return names


def check(found: Sequence[Block], document: Document = CLUSTER) -> list[str]:
    """What keeps the document from running as written: blocks that are not the setup and its
    steps in order, or a command problem (``command_problems``)."""
    labels = [b.label for b in found]
    problems = []
    if labels != ["setup", *document.steps]:
        last = document.steps[-1]
        problems.append(f"the blocks are {labels}, not setup and steps 1 to {last} in order")
    return problems + command_problems(found)


def command_problems(found: Sequence[Block]) -> list[str]:
    """A placeholder, or a variable that no earlier block (nor the same one) defines."""
    problems = []
    defined = set(_BUILTIN)
    for block in found:
        defined |= _defined(block.code)
        for number, line in enumerate(_code_lines(block.code), 1):
            where = f"{block.label}:{number}"
            if _PLACEHOLDER.search(line):
                problems.append(f"{where}: a placeholder")
            for name in _USE.findall(line):
                if name not in defined:
                    problems.append(f"{where}: ${name} is not defined before")
    return problems


def compose(found: Sequence[Block], document: Document = CLUSTER) -> str:
    """One bash script: each block after a banner and its own commands, as written."""
    parts = ["set -euo pipefail"]
    for block in found:
        name = f"Step {block.label}" if block.label.isdigit() else block.label.capitalize()
        shown = "\n".join(f"$ {line}" for line in block.code.rstrip("\n").splitlines())
        if _END in shown:
            raise ValueError(f"a demo block holds {_END}")
        parts += [
            f"printf '\\n%s\\n' {shlex.quote(f'=== {name}: {block.title} ===')}",
            f"cat <<'{_END}'\n{shown}\n{_END}",
            "echo '--- output'",
            block.code.rstrip("\n"),
        ]
    parts.append(f"printf '\\n%s\\n' {shlex.quote(document.passed)}")
    return "\n".join(parts) + "\n"


def find_bash(*, windows: bool | None = None) -> str | None:
    """Git Bash on Windows (never the WSL launcher), bash on Linux and WSL.

    On Windows: Git for Windows' usual places (``Program Files``, the 64-bit one, the x86 one,
    the per-user install), then a ``bash`` on the PATH unless it is the WSL launcher (under
    ``System32``) or the Store's alias (``WindowsApps``)."""
    if not (os.name == "nt" if windows is None else windows):
        return shutil.which("bash")
    places = [
        (os.environ.get(name), "Git/bin/bash.exe")
        for name in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")
    ]
    places.append((os.environ.get("LOCALAPPDATA"), "Programs/Git/bin/bash.exe"))
    for root, tail in places:
        if root and (Path(root) / tail).is_file():
            return str(Path(root) / tail)
    found = shutil.which("bash")
    if found is None:
        return None
    lowered = found.replace("/", "\\").lower()
    if "\\system32\\" in lowered or "\\windowsapps\\" in lowered:
        return None
    return found


def run(script: str, *, bash: str, out: Writer, cwd: Path = ROOT) -> tuple[int, str | None]:
    """Run ``script`` in bash, writing its output to ``out`` as it comes; return the exit code
    and the label of the last block that started. A watchdog kills bash when a step runs past
    ``STEP_TIMEOUT_S`` or the whole past ``TIMEOUT_S``, even one that prints nothing."""
    last: str | None = None
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "demo.sh"
        path.write_text(script, encoding="utf-8", newline="\n")
        proc = subprocess.Popen(  # nosec B603 - bash on the demo's own blocks, fixed argv
            [bash, path.as_posix()],
            cwd=cwd,
            # The blocks and deploy/kind take this interpreter, which has bladerunner.
            env={"PYTHON": sys.executable, **os.environ},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if proc.stdout is None:  # pragma: no cover - stdout=PIPE always gives one
            raise RuntimeError("bash gave no output pipe")
        stream = proc.stdout
        started = time.monotonic()
        step_at = [started]
        labels: list[str] = []
        stop = threading.Event()  # nothing more is written once the run is over

        def reader() -> None:
            for raw in stream:
                if stop.is_set():
                    return
                line = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
                out.write(line)
                out.flush()
                banner = _BANNER.match(line)
                if banner:
                    labels.append(banner[2] or banner[1].lower())
                    step_at[0] = time.monotonic()

        thread = threading.Thread(target=reader, name="demo-output", daemon=True)
        thread.start()
        fired: str | None = None  # which bound killed the run: "step" or "whole"
        fired_in = "setup"
        try:
            while proc.poll() is None:
                now = time.monotonic()
                if now - started > TIMEOUT_S or now - step_at[0] > STEP_TIMEOUT_S:
                    fired = "whole" if now - started > TIMEOUT_S else "step"
                    fired_in = labels[-1] if labels else "setup"  # the step that hung
                    _kill_tree(proc.pid)  # a hung step's children hold the output pipe
                    break
                time.sleep(0.2)
            try:
                code = proc.wait(30)
            except subprocess.TimeoutExpired:  # bash outlived its kill: end it, report it
                proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(5)
                code = 124
            thread.join(5)  # a child that outlives bash may keep the pipe: not waited for
        except BaseException:
            _kill_tree(proc.pid)
            proc.wait()
            raise
        finally:
            stop.set()
        last = labels[-1] if labels else None
        if fired is not None:
            where = fired_in
            if fired == "whole":
                out.write(f"\nTIMED OUT: the whole demo after {TIMEOUT_S:g} s (in step {where})\n")
            else:
                out.write(f"\nTIMED OUT: step {where} after {STEP_TIMEOUT_S:g} s\n")
            out.flush()
            code = code or 124
    return code, last


def _kill_tree(pid: int) -> None:
    """Kill bash and every process it started (a hung kubectl keeps the pipe open)."""
    import psutil

    try:
        root = psutil.Process(pid)
        family = [*root.children(recursive=True), root]
    except psutil.NoSuchProcess:
        return
    for member in family:
        with contextlib.suppress(psutil.NoSuchProcess):
            member.kill()


def session_of(output: str) -> str | None:
    """The last session the demo opened (its step prints ``session: hs-...``), if any."""
    found = _SESSION.findall(output)
    return found[-1] if found else None


def cleanup(
    setup: Block, session_id: str | None, last: str | None, document: Document = CLUSTER
) -> str:
    """After a failure: the bash that aborts the demo's session (if a step opened one) and, if the
    runbook ran (the last step), scales the control plane back up. The arena is taken down, with
    what its session may have contained. Empty when there is nothing to do."""
    commands = []
    if session_id is not None and last in document.in_session:
        commands.append(f"ctl hunt abort {session_id} --actor demo-operator || true")
        if document.arena:  # its name is k8s.session_rbac.isolation_name's
            commands.append(
                f"kubectl -n agents delete {CALICO_POLICIES} br-{session_id}-isolate"
                " --ignore-not-found || true"
            )
    if document.arena and last in document.steps:
        commands.append("bash deploy/kind/arena.sh down || true")
    if last == document.steps[-1]:
        for name in DEPLOYMENTS:
            commands.append(
                f"kubectl -n bladerunner-system scale deployment {name} --replicas=1 || true"
            )
        for name in DEPLOYMENTS:
            commands.append(
                f"kubectl -n bladerunner-system rollout status deploy/{name} --timeout=300s || true"
            )
    if not commands:
        return ""
    return "\n".join(["set -uo pipefail", setup.code.rstrip("\n"), *commands]) + "\n"


def _gate() -> object:
    spec = importlib.util.spec_from_file_location("br_verify_gate", ROOT / "scripts" / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("scripts/verify.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules["br_verify_gate"] = module  # its dataclasses look themselves up there
    spec.loader.exec_module(module)
    return module


def cluster_problem() -> str:
    """Why ``kind-bladerunner`` cannot be used now ("" if it can): the gate's own check, with
    kind and kubectl pinned by sha256, the context ``kind-bladerunner`` and ``/readyz``."""
    gate = _gate()
    with tempfile.TemporaryDirectory() as folder:
        kubeconfig, why = gate.integration_kubeconfig(Path(folder))  # type: ignore[attr-defined]
    return "" if kubeconfig is not None else str(why)


class _Tee:
    def __init__(self, *outs: Writer) -> None:
        self._outs = outs

    def write(self, text: str) -> None:
        for out in self._outs:
            out.write(text)

    def flush(self) -> None:
        for out in self._outs:
            out.flush()


def _say(out: Writer, text: str) -> None:
    out.write(text + "\n")
    out.flush()


def _prelude(args: argparse.Namespace) -> str:
    """What runs before the document's steps: the options' own commands."""
    if args.recreate:
        return "bash deploy/kind/down.sh\nbash deploy/kind/up.sh\n"
    if args.deploy:
        return "bash deploy/kind/up.sh\n"
    return ""


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a demo on the local cluster.")
    parser.add_argument(
        "--doc", type=Path, help="the demo to run (default: examples/cluster_session_demo.md)"
    )
    parser.add_argument("--deploy", action="store_true", help="run deploy/kind/up.sh first")
    parser.add_argument(
        "--recreate", action="store_true", help="delete kind-bladerunner and create it again"
    )
    parser.add_argument(
        "--require-cluster",
        action="store_true",
        help="NOT RUN (exit 3) instead of creating kind-bladerunner if it is not there",
    )
    parser.add_argument("--output", type=Path, help="also write the whole output to this file")
    args = parser.parse_args(argv)
    if args.recreate and args.require_cluster:
        parser.error("--recreate deletes the cluster: it does not go with --require-cluster")
    document = replace(CLUSTER, path=DOC)
    if args.doc is not None:
        asked = (ROOT / args.doc).resolve()
        known = [one for one in (document, ARENA) if one.path.resolve() == asked]
        if not known:
            parser.error("--doc is examples/cluster_session_demo.md or examples/arena_demo.md")
        document = known[0]
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    saved = args.output.open("w", encoding="utf-8", newline="\n") if args.output else None
    out: Writer = _Tee(sys.stdout, saved) if saved else sys.stdout
    try:
        return _demo(args, document, out)
    finally:
        if saved:
            saved.close()


def _demo(args: argparse.Namespace, document: Document, out: Writer) -> int:
    bash = find_bash()
    if bash is None:
        _say(out, "NOT RUN: bash is not installed (Git Bash on Windows)")
        return NOT_RUN
    if args.require_cluster:
        problem = cluster_problem()
        if problem:
            _say(out, f"NOT RUN: {problem}")
            return NOT_RUN
    found = blocks(document.path.read_text(encoding="utf-8"))
    problems = check(found, document)
    if problems:
        _say(out, "the demo document does not run as written:\n" + "\n".join(problems))
        return FAILED
    prelude = _prelude(args)
    if prelude:
        found = [found[0], Block("prelude", "the options' commands", prelude), *found[1:]]
    _say(out, f"{document.name}: {document.path.as_posix()}")
    buffer = _Capture(out)
    code, last = run(compose(found, document), bash=bash, out=buffer)
    if code == 0:
        return 0
    where = f"step {last}" if last and last.isdigit() else str(last)
    _say(out, f"\n{document.name}: FAILED at {where}")
    undo = cleanup(found[0], session_of(buffer.text()), last, document)
    if undo:
        _say(out, "--- cleaning up after the failure")
        run(undo, bash=bash, out=out)
    return FAILED


class _Capture:
    """Writes through to ``out`` and keeps the text (to find the demo's session)."""

    def __init__(self, out: Writer) -> None:
        self._out = out
        self._parts: list[str] = []

    def write(self, text: str) -> None:
        self._parts.append(text)
        self._out.write(text)

    def flush(self) -> None:
        self._out.flush()

    def text(self) -> str:
        return "".join(self._parts)


if __name__ == "__main__":
    sys.exit(main())
