# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA's own container and the engine's end of it (TASK-034, ADR-017 item 8 and amendment 1,
points 3 to 6). Here both ends run over a local socket with a fake CCHIA; what depends on Linux
(uids, ``/proc``, signals, modes) is in ``test_cchia_container_docker.py``."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import socket
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bladerunner.cchia import DISCARD_S, container, remote, runner
from bladerunner.cchia.runner import CLEANUP_S, RunResult
from bladerunner.controller.server import ControlServer
from bladerunner.controller.settings import (
    MAX_AFTER_DEADLINE_S,
    MAX_BEFORE_DEADLINE_S,
    MIN_PASS_DEADLINE_S,
    CchiaContainerSettings,
)
from bladerunner.controller.wire import RequestRefused, recv_message
from bladerunner.hunt.evidence import CchiaOutputTooLarge, EvidenceStore, verify_evidence
from bladerunner.hunt.redaction_worker import LOST_CLOSING, LOST_TIMEOUT, RedactionLost
from bladerunner.policy.cchia_token import CchiaToken
from tests.test_cchia_ingest import assessment, result
from tests.test_cchia_session import SCHEMA
from tests.test_hunt_evidence import SCOPE, make_info

TOKEN = CchiaToken("aaa.bbb.ccc", 2**40)
SECRET = "hunter2-very-secret"  # pragma: allowlist secret - a fake the redactor must hide
RUN = "run-" + "0" * 32
OTHER = "run-" + "1" * 32
SHORT = {"before": DISCARD_S + CLEANUP_S + 2}

_HEAD = """
import hashlib, json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
output = Path(args[args.index("--output") + 1])
def finish():
    files = [p for p in sorted(output.rglob("*")) if p.is_file()]
    listed = [{"path": p.relative_to(output).as_posix(),
               "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]
    (output / "manifest.json").write_text(json.dumps({"artifacts": listed}), encoding="utf-8")
"""
GOOD = (
    _HEAD
    + """
data = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
(output / "assessment.json").write_text(json.dumps(data), encoding="utf-8")
(output / "evidence").mkdir()
pod = {"env": [{"name": "DB_PASSWORD", "value": "SECRET"}]}
(output / "evidence" / "pod.json").write_text(json.dumps(pod), encoding="utf-8")
(output / "report.md").write_text("password: SECRET", encoding="utf-8")
finish()
""".replace("SECRET", SECRET)
)
SLEEP = _HEAD + "(output / 'partial.json').write_text('{}')\ntime.sleep(60)\n"


_BOXES: list[Box] = []


@pytest.fixture(autouse=True)
def _close_the_servers() -> Iterator[None]:
    """No test leaves its server's thread running: a later test that traces every bytecode, under
    coverage, crashes the interpreter (CPython 3.12 on Windows) while other threads run."""
    yield
    while _BOXES:
        box = _BOXES.pop()
        box.server.close()
        box.thread.join(5)
        assert not box.thread.is_alive()


def _run(config: Any, output: Path, namespace: str, **kwargs: Any) -> RunResult:
    """The real runner on the fake CCHIA: no kubectl to stage, which only the image has."""
    return runner.run(dataclasses.replace(config, collectors=()), output, namespace, **kwargs)


class Box:
    """The container's end, served on a local TCP socket, and the engine's end."""

    def __init__(
        self,
        tmp: Path,
        body: str = GOOD,
        *,
        sweep: Callable[[], bool] | None = None,
        own_socket: Callable[[], bool] = lambda: True,
        run: Callable[..., RunResult] = _run,
        answer: Callable[[Any], Any] | None = None,
        deadlines: dict[str, float] | None = None,
    ) -> None:
        self.tmp = tmp
        (tmp / "work").mkdir()
        (tmp / "output").mkdir()
        entry = tmp / "fake.py"
        entry.write_text(body, encoding="utf-8")
        data = assessment(result("CCHIA-K8S-001", "PASS"))
        data["limitations"] = [f"password={SECRET}"]
        entry.with_suffix(".json").write_text(json.dumps(data), encoding="utf-8")
        (tmp / "ca.crt").write_text("CA TEXT", encoding="utf-8")
        self.settings = CchiaContainerSettings(
            socket="/run/cchia.sock",
            engine_uid=10002,
            work_dir=str(tmp / "work"),
            output_dir=str(tmp / "output"),
            ca_file=str(tmp / "ca.crt"),
            python=sys.executable,
            entry=str(entry),
            kubectl="/opt/cchia-bin/kubectl",
            collectors=("kubectl-rbac", "kubectl-workloads"),
        )
        self.left: list[int] = []
        self.sweeps = 0
        self.runs = container.Runs(
            self.settings,
            "https://10.96.0.1:443",
            b"CA TEXT",
            sweep=sweep or self._sweep,
            leave=self.left.append,
            own_socket=own_socket,
            runner=run,
        )
        self.handlers = dict(self.runs.handlers())
        if answer is not None:
            self.handlers["cchia.run"] = answer
        listener = socket.create_server(("127.0.0.1", 0))
        self.port = listener.getsockname()[1]
        self.server = ControlServer(listener, self.handlers, authorize=lambda conn: True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        _BOXES.append(self)
        self.asked: list[tuple[str, float]] = []
        self.store = EvidenceStore(tmp / "ev", make_info())
        self.info = SimpleNamespace(scope=SCOPE, session_id=make_info().session_id)
        self.token: Callable[..., Any] = self._token
        self.assessor = remote.ContainerAssessor(
            connect=lambda: socket.create_connection(("127.0.0.1", self.port), 2),
            token=lambda *a, **k: self.token(*a, **k),
            output_dir=tmp / "output",
            schema=SCHEMA,
            deadlines=deadlines or {"before": 20.0, "after": 60.0},
        )

    def _sweep(self) -> bool:
        self.sweeps += 1
        return True

    def _token(self, session_id: str, *, wait_s: float, cancel: Any = None) -> Any:
        self.asked.append((session_id, wait_s))
        return TOKEN, "issued"

    def run(self, **changes: Any) -> Any:
        return self.runs.handlers()["cchia.run"](_args(**changes))

    def ask(self, phase: str = "before", **limits: Any) -> tuple[str, dict[str, Any]]:
        kind, payload = self.assessor(phase, self.info, self.store, **limits)  # type: ignore[arg-type]
        return kind, dict(payload)

    @property
    def folder(self) -> Path:
        return self.tmp / "ev" / self.info.session_id / "cchia" / "before"

    def outputs(self) -> list[str]:
        return [p.name for p in (self.tmp / "output").iterdir()]

    def idle(self) -> None:
        """Wait until the engine's turn is free: the container has answered, and been told."""
        assert self.assessor._turn.acquire(timeout=10)
        self.assessor._turn.release()


def _args(**changes: Any) -> dict[str, Any]:
    args = {"run_id": RUN, "namespace": "agents", "deadline_s": 20, "token": TOKEN.token}
    return {**args, **changes}


def _code(call: Callable[[], object]) -> str:
    with pytest.raises(RequestRefused) as refused:
        call()
    return refused.value.code


# --- the container's end ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": "../x"},
        {"run_id": 3},
        {"namespace": "agents;ls"},
        {"namespace": None},
        {"deadline_s": 0},
        {"deadline_s": True},
        {"deadline_s": float("nan")},
        {"deadline_s": MAX_AFTER_DEADLINE_S + 1},
        {"token": "not a token"},
        {"token": 'a.b.c"\n'},
        {"token": "a." + "b" * 4000 + ".c"},
        {"extra": 1},
    ],
)
def test_the_container_refuses_a_malformed_run(tmp_path: Path, change: dict[str, Any]) -> None:
    box = Box(tmp_path)
    assert _code(lambda: box.run(**change)) == "bad_request"
    assert not list((tmp_path / "work").iterdir()) and box.sweeps == 0
    for name in ("cchia.cancel", "cchia.done"):
        assert _code(lambda name=name: box.handlers[name]({"run_id": "x"})) == "bad_request"  # type: ignore[misc]


def test_the_kubeconfig_is_fixed_private_and_holds_one_context(tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def look(config: Any, output: Path, namespace: str, **_: Any) -> RunResult:
        seen["text"] = config.kubeconfig.read_text(encoding="utf-8")
        seen["mode"] = os.stat(config.kubeconfig).st_mode & 0o777
        seen["config"] = config
        return RunResult("failed", 3, output)

    box = Box(tmp_path, run=look)
    assert box.run() == {"outcome": "failed", "returncode": 3, "reason": ""}
    ca = base64.b64encode(b"CA TEXT").decode()
    cluster = {"server": "https://10.96.0.1:443", "certificate-authority-data": ca}
    context = {"cluster": "session", "user": "session", "namespace": "agents"}
    assert json.loads(seen["text"]) == {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{"name": "session", "cluster": cluster}],
        "users": [{"name": "session", "user": {"token": TOKEN.token}}],
        "contexts": [{"name": "session", "context": context}],
        "current-context": "session",
    }
    for word in ("exec", "auth-provider", "insecure-skip-tls-verify"):
        assert word not in seen["text"]
    if os.name != "nt":
        assert seen["mode"] == 0o600
    private = str(tmp_path / "work" / RUN)
    assert str(seen["config"].kubeconfig).startswith(private)
    assert str(seen["config"].work_root).startswith(private)


def test_the_runs_environment_has_no_home_and_one_kubeconfig(tmp_path: Path) -> None:
    body = _HEAD + "(output / 'env.json').write_text(json.dumps(dict(os.environ)))\nfinish()\n"
    Box(tmp_path, body).run()
    env = json.loads((tmp_path / "output" / RUN / "out" / "env.json").read_text("utf-8"))
    assert "HOME" not in env and "USERPROFILE" not in env
    assert env["KUBECONFIG"].endswith("kubeconfig") and os.pathsep not in env["KUBECONFIG"]
    assert TOKEN.token not in json.dumps(env)


@pytest.mark.parametrize("how", ["completed", "failed", "cancelled", "timeout", "error"])
def test_the_kubeconfig_lives_only_during_the_run(tmp_path: Path, how: str) -> None:
    paths: list[Path] = []

    def watched(config: Any, output: Path, namespace: str, **kwargs: Any) -> RunResult:
        paths.append(config.kubeconfig)
        assert config.kubeconfig.is_file()
        if how == "error":
            raise RuntimeError("the runner broke")
        return _run(config, output, namespace, **kwargs)

    body = {"completed": GOOD, "failed": "import sys; sys.exit(3)"}.get(how, SLEEP)
    box = Box(tmp_path, body, run=watched)
    if how == "cancelled":
        threading.Timer(0.5, box.handlers["cchia.cancel"], [{"run_id": RUN}]).start()
    assert box.run(deadline_s=1 if how == "timeout" else 20)["outcome"] == how
    assert paths and not paths[0].exists()
    assert list((tmp_path / "work").iterdir()) == []
    assert box.outputs() == ([RUN] if how == "completed" else [])


def test_the_kubeconfig_goes_even_if_the_runs_folder_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Box(tmp_path)
    real, calls = container.wipe, []

    def stuck(root: Path, seconds: float, keep: str | None = None) -> bool:
        calls.append(root)
        return real(root, seconds, keep) if len(calls) <= 2 else False  # the two before the run

    monkeypatch.setattr(container, "wipe", stuck)
    assert box.run()["outcome"] == "leftover_files"  # and its output is not published
    assert box.left == [1]  # the container ends, and empties them as it is asked for a run again
    assert (tmp_path / "work" / RUN).is_dir()
    assert not (tmp_path / "work" / RUN / "kubeconfig").exists()


def test_a_cancel_that_arrives_before_its_run_still_stops_it(tmp_path: Path) -> None:
    box = Box(tmp_path, SLEEP)
    box.handlers["cchia.cancel"]({"run_id": RUN})
    assert box.run()["outcome"] == "cancelled"


def test_the_container_runs_one_at_a_time(tmp_path: Path) -> None:
    box = Box(tmp_path, SLEEP)
    first = threading.Thread(target=box.run)
    first.start()
    while not box.outputs():
        time.sleep(0.01)
    assert _code(lambda: box.run(run_id=OTHER)) == "busy"
    assert _code(lambda: box.handlers["cchia.done"]({"run_id": RUN})) == "busy"
    box.handlers["cchia.cancel"]({"run_id": RUN})
    first.join(10)
    assert not first.is_alive()


@pytest.mark.parametrize("sweeps", [[False], [True, False]], ids=["before", "after"])
def test_a_process_left_over_refuses_the_run_and_ends_the_container(
    tmp_path: Path, sweeps: list[bool]
) -> None:
    """Before the run, nothing starts; after it, nothing is published."""
    box = Box(tmp_path, sweep=iter(sweeps).__next__)
    assert box.run()["outcome"] == "leftover_process"
    assert box.left == [1] and box.outputs() == []
    assert box.run()["outcome"] == "leftover_process"  # it is leaving: nothing more runs


def test_a_run_that_replaced_the_socket_ends_the_container(tmp_path: Path) -> None:
    box = Box(tmp_path, own_socket=lambda: False)
    assert box.run()["outcome"] == "socket_replaced"
    assert box.left == [1] and box.outputs() == []


def test_every_run_starts_from_empty_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = Box(tmp_path)
    for name in ("work", "output"):
        (tmp_path / name / "old").mkdir()
        (tmp_path / name / "old" / "kubeconfig").write_text("old", encoding="utf-8")
        (tmp_path / name / "loose").write_text("old", encoding="utf-8")
    assert box.run()["outcome"] == "completed"
    assert box.outputs() == [RUN]
    assert box.handlers["cchia.done"]({"run_id": OTHER}) == {"deleted": False}
    assert box.handlers["cchia.done"]({"run_id": RUN}) == {"deleted": True}
    assert box.outputs() == []
    monkeypatch.setattr(container, "wipe", lambda root, seconds, keep=None: False)
    assert box.run()["outcome"] == "leftover_files"
    assert box.left == [1]


def test_a_run_leaves_nothing_but_its_output_in_the_volumes(tmp_path: Path) -> None:
    junk = """
volume = output.parent.parent
(volume / "junk").mkdir()
(volume / "junk" / "big").write_bytes(b"x" * 100000)
(volume / "loose").write_text("x")
(output.parent / "beside").write_text("x")
"""
    box = Box(tmp_path, GOOD + junk)
    assert box.run()["outcome"] == "completed"
    assert box.outputs() == [RUN]
    assert [p.name for p in (tmp_path / "output" / RUN).iterdir()] == ["out"]
    assert list((tmp_path / "work").iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_a_completed_runs_folders_are_open_to_the_engines_group_alone(tmp_path: Path) -> None:
    # The engine reads them through the pod's fsGroup (10000): other users get nothing.
    box = Box(tmp_path, GOOD)
    assert box.run()["outcome"] == "completed"
    top = tmp_path / "output" / RUN
    for path in (top, top / "out"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o750, path


@pytest.mark.parametrize("volume", ["output", "work"])
def test_what_a_run_writes_anywhere_in_its_volumes_counts_in_its_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, volume: str
) -> None:
    monkeypatch.setattr(container, "MAX_OUTPUT_BYTES", 50_000)
    body = f"""
(output.parent.parent.parent / "{volume}" / "junk").write_bytes(b"x" * 200000)
"""
    box = Box(tmp_path, GOOD + body)
    assert box.run()["outcome"] == "output_too_large"
    assert box.outputs() == []


def test_wipe_empties_folders_without_permissions_and_of_any_depth(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    (outside / "in").mkdir(parents=True)
    (outside / "kept").write_text("x", encoding="utf-8")
    (root / "dark" / "in").mkdir(parents=True)
    (root / "dark" / "in" / "file").write_text("x", encoding="utf-8")
    (root / "keep").mkdir()
    try:
        (root / "link").symlink_to(outside / "kept")
    except OSError:  # this account cannot create links
        pass
    (root / "dark" / "in").chmod(0)
    (root / "dark").chmod(0)
    here = os.getcwd()
    try:  # deeper than rmtree recurses, and than a path may be
        os.chdir(root)
        for _ in range(1500 if os.name == "posix" else 30):
            os.mkdir("d")
            os.chdir("d")
    finally:
        os.chdir(here)
    assert container.wipe(root, 0, keep="keep") is False  # no time: it says so
    assert container.wipe(root, 10, keep="keep") is True
    assert [p.name for p in root.iterdir()] == ["keep"]
    assert (outside / "kept").exists()
    assert container.wipe(root, 10) is True and list(root.iterdir()) == []
    assert container.wipe(tmp_path / "missing", 1) is False


def test_a_socket_whose_mode_changed_is_restored_and_a_replaced_one_is_not(tmp_path: Path) -> None:
    """``own_socket``: the same file with another mode is given its own back, and what else is in
    the socket's folder goes; another file, or none, says the container must end."""
    path = tmp_path / "run" / "cchia.sock"
    path.parent.mkdir()

    class Service:
        def __init__(self) -> None:
            self.path = path

        def start(self) -> None:
            assert list(path.parent.iterdir()) == []  # an earlier life's leftovers are gone
            path.write_text("", encoding="utf-8")
            path.chmod(container.ENGINE_SOCKET_MODE)

    path.mkdir()  # a run put a folder in the socket's place, and the container ended
    (path / "in").write_text("x", encoding="utf-8")
    runtime = container.CchiaRuntime(runs=None, service=Service())  # type: ignore[arg-type]
    before = os.umask(0o022)
    try:
        runtime.start()
    finally:
        os.umask(before)
    mode = path.stat().st_mode
    path.chmod(0o400)
    (path.parent / "junk").write_text("x", encoding="utf-8")
    assert runtime.own_socket() is True
    assert path.stat().st_mode == mode and [p.name for p in path.parent.iterdir()] == [path.name]
    path.rename(tmp_path / "away")
    assert runtime.own_socket() is False
    path.write_text("", encoding="utf-8")
    assert runtime.own_socket() is False


def test_the_limits_of_a_run_are_set_before_cchia_starts(tmp_path: Path) -> None:
    seen: list[Any] = []

    def run(config: Any, output: Path, namespace: str, **kwargs: Any) -> RunResult:
        seen.append(runner.build_argv(config, output, tmp_path, namespace))
        return _run(dataclasses.replace(config, launcher=()), output, namespace, **kwargs)

    box = Box(tmp_path, run=run)
    box.runs._launcher = container.LAUNCHER
    assert box.run()["outcome"] == "completed"
    assert tuple(seen[0][: len(container.LAUNCHER)]) == container.LAUNCHER
    assert seen[0][len(container.LAUNCHER)] == sys.executable
    for limit in ("RLIMIT_NPROC", "RLIMIT_FSIZE", "RLIMIT_CORE"):
        assert limit in container.LAUNCHER[-1]


def test_the_sweep_kills_only_as_the_first_process_of_its_own_namespace(tmp_path: Path) -> None:
    killed: list[tuple[int, int]] = []

    def kill(pid: int, number: int) -> None:
        killed.append((pid, number))
        (tmp_path / "77").rmdir()

    def sweep(me: int, kill: Callable[[int, int], None] = kill) -> bool:
        return container.sweep(tmp_path, me=me, kill=kill, reap=lambda: None, seconds=0.1)

    (tmp_path / "cpuinfo").touch()
    assert sweep(1) is False  # its own process is not listed: unread is never "none"
    (tmp_path / "1").mkdir()
    assert sweep(1) is True and killed == []
    (tmp_path / "77").mkdir()
    (tmp_path / "500").mkdir()
    assert sweep(500) is False and killed == []  # never outside a namespace of its own
    (tmp_path / "500").rmdir()
    assert sweep(1) is True and killed == [(-1, 9)]
    (tmp_path / "77").mkdir()
    assert sweep(1, lambda pid, number: None) is False  # it survives
    assert container.sweep(tmp_path / "none", me=1, kill=kill, reap=lambda: None) is False


def test_the_container_starts_only_as_the_first_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Box(tmp_path).settings
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT", "443")
    with pytest.raises(RuntimeError, match="first process"):
        container.build_container(settings)
    protected: list[bool] = []
    monkeypatch.setattr(container.os, "getpid", lambda: 1)
    monkeypatch.setattr(container, "protect_memory", lambda: protected.append(True))
    assert container.build_container(settings).runs.server == "https://10.96.0.1:443"
    assert protected == [True]
    (tmp_path / "ca.crt").unlink()
    with pytest.raises(OSError):
        container.build_container(settings)


def test_a_run_that_does_not_end_ends_the_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(container, "WATCHDOG_S", 0.1)

    def stuck(config: Any, output: Path, namespace: str, **_: Any) -> RunResult:
        time.sleep(1)
        return RunResult("timeout", None, output)

    box = Box(tmp_path, run=stuck)
    box.run(deadline_s=0.2)
    assert box.left == [1]


# --- the engine's end ------------------------------------------------------------------------


def test_a_pass_seals_the_redacted_output_and_the_record_of_the_originals(tmp_path: Path) -> None:
    box = Box(tmp_path)
    kind, payload = box.ask()
    assert (kind, payload["status"], payload["files_withheld"]) == (
        "cchia_assessment",
        "evidence",
        1,
    )
    names = sorted(p.relative_to(box.folder).as_posix() for p in box.folder.rglob("*.*"))
    assert names == ["assessment.json", remote.RECORD, "evidence/pod.json", "manifest.json"]
    assert all(SECRET not in p.read_text("utf-8") for p in box.folder.rglob("*.json"))
    record = json.loads((box.folder / remote.RECORD).read_text("utf-8"))
    files = {item["path"]: item for item in record["files"]}
    text = f"password: {SECRET}".encode()
    assert files["report.md"] == {
        "path": "report.md",
        "size": len(text),
        "sha256": hashlib.sha256(text).hexdigest(),
        "sealed": "withheld",
        "reason": "not_json",
    }
    sealed = hashlib.sha256((box.folder / "evidence" / "pod.json").read_bytes()).hexdigest()
    assert files["evidence/pod.json"]["sealed"] == "redacted"
    assert files["evidence/pod.json"]["sealed_sha256"] == sealed
    assert record["cchia_manifest"] == {"matches_originals": True, "matches_sealed": False}
    assert payload["assessment_sha256"] == files["assessment.json"]["sealed_sha256"]
    digest = box.store.seal()
    assert (
        verify_evidence(tmp_path / "ev" / box.info.session_id, expected_manifest_sha256=digest)
        == []
    )
    box.idle()
    assert box.outputs() == []  # deleted once copied
    assert box.asked[0][0] == box.info.session_id


def test_no_token_reaches_a_log_or_the_evidence(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    box = Box(tmp_path)
    box.ask()
    box.store.seal()
    assert TOKEN.token not in caplog.text
    found = [p for p in (tmp_path / "ev").rglob("*") if p.is_file()]
    assert found and all(TOKEN.token.encode() not in p.read_bytes() for p in found)


def test_a_pass_without_its_token_records_no_credential(tmp_path: Path) -> None:
    box = Box(tmp_path)
    box.token = lambda *a, **k: (None, "no_binding")
    assert box.ask() == (
        "cchia_unavailable",
        {"status": "no_evidence", "reason": "no_credential", "credential": "no_binding"},
    )
    assert box.sweeps == 0  # nothing ran


@pytest.mark.parametrize("who", ["engine", "container"])
def test_a_pass_that_gets_no_turn_records_busy(tmp_path: Path, who: str) -> None:
    box = Box(tmp_path, deadlines=SHORT)
    (box.assessor._turn if who == "engine" else box.runs._one).acquire()
    started = time.monotonic()
    assert box.ask()[1]["reason"] == "busy"
    assert time.monotonic() - started < 4


def test_a_pass_waits_its_turn_behind_another_session(tmp_path: Path) -> None:
    box = Box(tmp_path)
    box.assessor._turn.acquire()
    threading.Timer(0.5, box.assessor._turn.release).start()
    assert box.ask()[0] == "cchia_assessment"


@pytest.mark.parametrize("when", ["token", "turn", "run"])
def test_an_abort_never_waits_for_cchia(tmp_path: Path, when: str) -> None:
    box = Box(tmp_path, SLEEP)
    cancel = threading.Event()
    if when == "token":
        box.token = lambda *a, wait_s, cancel: (cancel.wait(wait_s), (None, "cancelled"))[1]
    elif when == "turn":
        box.assessor._turn.acquire()
    threading.Timer(0.5, cancel.set).start()
    started = time.monotonic()
    assert box.ask(cancel=cancel)[1]["reason"] == "cancelled"
    assert time.monotonic() - started < 1.5
    if when == "run":
        box.idle()
        assert list((tmp_path / "work").iterdir()) == []


def test_the_next_run_waits_until_the_cancelled_one_is_dead(tmp_path: Path) -> None:
    """Its processes could still hold the container's socket: no token goes out before."""
    release = threading.Event()

    def slow_to_die(config: Any, output: Path, namespace: str, **_: Any) -> RunResult:
        release.wait(20)
        return RunResult("cancelled", None, output)

    box = Box(tmp_path, run=slow_to_die)
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    assert box.ask(cancel=cancel)[1]["reason"] == "cancelled"
    assert not box.assessor._turn.acquire(blocking=False)
    release.set()
    box.idle()


@pytest.mark.parametrize("outcome", ["failed", "timeout", "output_too_large", "leftover_process"])
def test_a_run_that_did_not_complete_is_no_evidence(tmp_path: Path, outcome: str) -> None:
    box = Box(tmp_path, answer=lambda args: {"outcome": outcome, "returncode": None, "reason": ""})
    assert box.ask()[1]["reason"] == outcome
    assert not box.folder.exists()


@pytest.mark.parametrize(
    "answer",
    [
        None,
        [],
        {"outcome": "completed"},
        {"outcome": "clean", "returncode": 0, "reason": ""},
        {"outcome": "completed", "returncode": "0", "reason": ""},
        {"outcome": "completed", "returncode": 0, "reason": "x" * 100},
        {"outcome": ["completed"], "returncode": 0, "reason": ""},
        {"outcome": "completed", "returncode": 0, "reason": "", "more": 1},
    ],
)
def test_a_malformed_answer_of_the_container_is_no_evidence(tmp_path: Path, answer: Any) -> None:
    found = Box(tmp_path, answer=lambda args: answer).ask()[1]
    assert found == {"status": "no_evidence", "reason": "container_answer_invalid"}


@pytest.mark.parametrize("how", ["closes", "huge", "garbage", "silent", "nobody"])
def test_a_container_that_breaks_the_exchange_is_no_evidence(tmp_path: Path, how: str) -> None:
    box = Box(tmp_path, deadlines=SHORT)
    listener = socket.create_server(("127.0.0.1", 0))
    box.port = listener.getsockname()[1]
    held: list[socket.socket] = []

    def serve() -> None:
        conn, _ = listener.accept()
        held.append(conn)
        recv_message(conn)
        conn.sendall({"huge": b"\xff" * 100, "garbage": b"\0\0\0\x03{{{"}.get(how, b""))
        if how != "silent":
            conn.close()

    if how == "nobody":
        listener.close()
    else:
        threading.Thread(target=serve, daemon=True).start()
    started = time.monotonic()
    reason = box.ask()[1]["reason"]
    assert time.monotonic() - started < SHORT["before"]
    expected = {"silent": "timeout", "nobody": "container_unavailable"}
    assert reason == expected.get(how, "container_lost")
    listener.close()


def test_the_turn_is_held_until_a_lost_container_is_surely_dead(tmp_path: Path) -> None:
    """A container that cut the exchange may be ending, with processes of the run still alive for
    an instant: one could answer in its place. No other token leaves before ``LOST_HOLD_S``."""

    def lost(args: Any) -> Any:
        raise SystemExit

    box = Box(tmp_path, answer=lost)
    assert box.ask()[1]["reason"] == "container_lost"
    lost_at = time.monotonic()
    assert box.assessor._turn.locked()
    assert box.assessor._turn.acquire(timeout=remote.LOST_HOLD_S + 2)
    assert time.monotonic() - lost_at >= remote.LOST_HOLD_S - 0.3


def _published(box: Box, make: Callable[[Path], object]) -> None:
    """The container answers ``completed`` over what ``make`` wrote: a hostile container."""

    def run(args: Any) -> dict[str, Any]:
        out = box.tmp / "output" / str(args["run_id"]) / "out"
        out.mkdir(parents=True)
        make(out)
        return {"outcome": "completed", "returncode": 0, "reason": ""}

    box.server._handlers["cchia.run"] = run


def _good(out: Path, **files: str) -> None:
    """An assessment, ``files`` (``_`` is a dot in their names) and a manifest that lists them."""
    data = assessment(result("CCHIA-K8S-001", "PASS"))
    (out / "assessment.json").write_text(json.dumps(data), encoding="utf-8")
    for name, text in files.items():
        (out / name.replace("__", ".")).write_text(text, encoding="utf-8")
    artifacts = [
        {
            "path": p.relative_to(out).as_posix(),
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        }
        for p in sorted(out.rglob("*"))
        if p.is_file()
    ]
    (out / "manifest.json").write_text(json.dumps({"artifacts": artifacts}), encoding="utf-8")


def _link(out: Path) -> None:
    _good(out)
    try:
        os.symlink(out.parents[2] / "ca.crt", out / "link.json")
    except OSError:
        pytest.skip("this account cannot create symbolic links")


def _deep(out: Path) -> None:
    (out / "/".join("abcdefghijklmnopqrst")).mkdir(parents=True)
    _good(out)


HOSTILE: dict[str, Callable[[Path], object]] = {
    "link": _link,
    "odd_name": lambda out: _good(out, **{"a b;$(x)__json": "{}"}),
    "secret_name": lambda out: _good(out, **{"ghp_" + "A1b2" * 9 + "__json": "{}"}),
    "deep": _deep,
    "own_record": lambda out: _good(out, **{remote.RECORD: "{}"}),
}


@pytest.mark.parametrize("how", sorted(HOSTILE))
def test_a_hostile_output_is_refused_whole(tmp_path: Path, how: str) -> None:
    box = Box(tmp_path)
    _published(box, HOSTILE[how])
    payload = box.ask()[1]
    assert (payload["reason"], payload["output_removed"]) == ("output_refused", True)
    assert not box.folder.exists()


@pytest.mark.parametrize("limit", ["MAX_OUTPUT_FILES", "MAX_OUTPUT_BYTES"])
def test_an_output_over_its_limits_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    monkeypatch.setattr(remote, limit, 1)
    box = Box(tmp_path)
    _published(box, _good)
    assert box.ask()[1]["reason"] == "output_too_large"
    assert not box.folder.exists()


def test_a_link_in_the_place_of_the_runs_folder_is_never_followed(tmp_path: Path) -> None:
    """``O_NOFOLLOW`` is of a path's last part alone: each folder above is opened from its own
    parent's descriptor."""
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "out").mkdir(parents=True)
    _good(elsewhere / "out")

    def make(out: Path) -> None:
        out.rmdir()
        out.parent.rmdir()
        try:
            out.parent.symlink_to(elsewhere, target_is_directory=True)
        except OSError:
            pytest.skip("this account cannot create symbolic links")

    box = Box(tmp_path)
    _published(box, make)
    assert box.ask()[1]["reason"] == "output_refused"
    assert not box.folder.exists()


def test_the_container_publishes_no_link_in_the_place_of_the_runs_folder(tmp_path: Path) -> None:
    body = """
import os
elsewhere = output.parents[2] / "elsewhere"
os.rename(output.parent, elsewhere)
try:
    os.symlink(elsewhere, output.parent, target_is_directory=True)
except OSError:
    os.rename(elsewhere, output.parent)
    (output.parents[2] / "no links").write_text("")
"""
    box = Box(tmp_path, GOOD + body)
    answer = box.run()
    if (tmp_path / "no links").exists():
        pytest.skip("this account cannot create symbolic links")
    assert answer["outcome"] == "error" and box.outputs() == []
    assert (tmp_path / "elsewhere" / "out" / "assessment.json").exists()  # nor emptied through it


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_a_pipe_put_in_a_files_place_since_the_look_holds_nobody(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def make(out: Path) -> None:
        _good(out)
        (out / "assessment.json").unlink()
        os.mkfifo(out / "assessment.json", 0o644)

    box = Box(tmp_path)
    _published(box, make)
    seen = os.stat(__file__)  # a regular file's, as the look saw it
    monkeypatch.setattr(remote._Folder, "stat", lambda self, name: seen)
    started = time.monotonic()
    assert box.ask()[1]["reason"] == "output_refused"
    assert time.monotonic() - started < 5


def test_a_file_that_is_withheld_counts_in_the_byte_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(remote, "MAX_OUTPUT_BYTES", 20_000)
    box = Box(tmp_path)
    _published(box, lambda out: _good(out, report__md="x" * 30_000))
    assert box.ask()[1]["reason"] == "output_too_large"


@pytest.mark.parametrize("how", ["changed", "missing", "extra", "no_manifest", "not_a_manifest"])
def test_an_output_that_is_not_what_cchias_manifest_says_is_no_evidence(
    tmp_path: Path, how: str
) -> None:
    def make(out: Path) -> None:
        _good(out, plan__json="{}")
        if how == "changed":
            (out / "plan.json").write_text("[]", encoding="utf-8")
        elif how == "missing":
            (out / "plan.json").unlink()
        elif how == "extra":
            (out / "more.json").write_text("{}", encoding="utf-8")
        elif how == "no_manifest":
            (out / "manifest.json").unlink()
        else:
            (out / "manifest.json").write_text('{"artifacts": [3]}', encoding="utf-8")

    box = Box(tmp_path)
    _published(box, make)
    assert box.ask()[1]["reason"] == "manifest_mismatch"
    assert not box.folder.exists()


def test_a_file_that_changes_while_it_is_copied_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What is checked, hashed and redacted is the one copy read: a later change is not seen."""
    box = Box(tmp_path)
    _published(box, _good)
    real = box.store.redact_cchia

    def change_first(worker: Any, payload: object, stop: Any, **limits: Any) -> Any:
        for path in (tmp_path / "output").rglob("*.json"):
            path.write_text(SECRET, encoding="utf-8")
        return real(worker, payload, stop, **limits)

    monkeypatch.setattr(box.store, "redact_cchia", change_first)
    assert box.ask()[0] == "cchia_assessment"
    assert SECRET not in (box.folder / "assessment.json").read_text("utf-8")


def test_an_assessment_past_the_limit_of_an_event_is_still_redacted_and_sealed(
    tmp_path: Path,
) -> None:
    """A namespace with many pods: past the 256 KiB of an event, within CCHIA's own limit."""

    def make(out: Path) -> None:
        pods = [{"env": [{"name": "DB_PASSWORD", "value": SECRET}]}] * 8000
        _good(out, pods__json=json.dumps(pods))

    box = Box(tmp_path)
    _published(box, make)
    assert box.ask()[0] == "cchia_assessment"
    sealed = (box.folder / "pods.json").read_text("utf-8")
    assert len(sealed) > 256 * 1024 and SECRET not in sealed


@pytest.mark.parametrize("how", ["too_large", "not_json", "redaction_refused", "redaction_lost"])
def test_an_assessment_that_cannot_be_redacted_is_redaction_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    text = {
        "too_large": json.dumps(["x" * (remote.MAX_JSON_BYTES + 1)]),
        "redaction_refused": json.dumps([2**80]),
        "redaction_lost": json.dumps([SECRET]),
    }.get(how, f"password={SECRET}")

    def lost(worker: Any, payload: object, stop: Any, **limits: Any) -> Any:
        raise RedactionLost(LOST_TIMEOUT)

    def make(out: Path) -> None:
        (out / "assessment.json").write_text(text, encoding="utf-8")
        sha = hashlib.sha256((out / "assessment.json").read_bytes()).hexdigest()
        listed = {"artifacts": [{"path": "assessment.json", "sha256": sha}]}
        (out / "manifest.json").write_text(json.dumps(listed), encoding="utf-8")

    box = Box(tmp_path)
    if how == "redaction_lost":
        monkeypatch.setattr(box.store, "redact_cchia", lost)
    _published(box, make)
    assert box.ask()[1]["reason"] == "redaction_failed"
    assert not (box.folder / "assessment.json").exists()  # withheld, never sealed raw
    record = json.loads((box.folder / remote.RECORD).read_text("utf-8"))
    assert {f["path"]: f.get("reason") for f in record["files"]}["assessment.json"] == how
    assert (
        verify_evidence(
            tmp_path / "ev" / box.info.session_id, expected_manifest_sha256=box.store.seal()
        )
        == []
    )


def test_an_output_past_the_evidence_quota_is_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(size: int) -> None:
        raise CchiaOutputTooLarge("full")

    box = Box(tmp_path)
    monkeypatch.setattr(box.store, "_take_cchia", full)
    payload = box.ask()[1]
    assert (payload["reason"], payload["output_removed"]) == ("output_too_large", True)
    assert not box.folder.exists()


@pytest.mark.parametrize("why", ["cancelled", "timeout"])
def test_the_copy_stops_at_an_abort_and_at_its_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    box = Box(tmp_path, deadlines=SHORT)
    _published(box, _good)
    cancel = threading.Event()

    def until_stopped(worker: Any, payload: object, stop: Any, **limits: Any) -> Any:
        if why == "cancelled":
            cancel.set()
        while not stop():
            time.sleep(0.01)
        raise RedactionLost(LOST_CLOSING)

    monkeypatch.setattr(box.store, "redact_cchia", until_stopped)
    assert box.ask(cancel=cancel)[1]["reason"] == why
    assert not box.folder.exists()


def test_a_recorder_or_a_phase_the_evidence_refuses_is_no_evidence(tmp_path: Path) -> None:
    box = Box(tmp_path)
    found = box.assessor("before", box.info, object())  # type: ignore[arg-type]
    assert found[1]["reason"] == "no_evidence_store"
    box.store.seal()
    assert box.ask()[1]["reason"] == "output_unavailable"
    assert box.asked == []


# --- the budget (amendment 1, point 6) -------------------------------------------------------


def test_the_cleanup_and_the_discard_come_out_of_the_runs_deadline(tmp_path: Path) -> None:
    seen: list[float] = []

    def run(args: Any) -> dict[str, Any]:
        seen.append(args["deadline_s"])
        return {"outcome": "failed", "returncode": 1, "reason": ""}

    box = Box(tmp_path, answer=run)
    box.ask("before", deadline_s=15.0)
    assert 0 < seen[0] <= 15.0 - CLEANUP_S - DISCARD_S
    assert box.asked[0][1] <= 15.0 - CLEANUP_S - DISCARD_S
    assert box.ask("after", deadline_s=CLEANUP_S + DISCARD_S)[1]["reason"] == "ttl_short"
    assert len(seen) == 1
    assert MIN_PASS_DEADLINE_S >= CLEANUP_S + DISCARD_S + remote.MIN_RUN_S


def test_the_worst_before_pass_ends_within_its_deadline(tmp_path: Path) -> None:
    """The worst case of ``hunt start``: the token comes late, then the run never ends. The pass
    still ends within its own deadline, the one ``OPEN_DEADLINE_S`` and ``hunt start`` count."""
    box = Box(tmp_path, SLEEP, deadlines=SHORT)

    def late(session_id: str, *, wait_s: float, cancel: Any = None) -> Any:
        assert wait_s <= 2.0
        time.sleep(0.8)
        return TOKEN, "issued"

    box.token = late
    started = time.monotonic()
    assert box.ask()[1]["reason"] == "timeout"
    assert time.monotonic() - started <= SHORT["before"] <= MAX_BEFORE_DEADLINE_S
