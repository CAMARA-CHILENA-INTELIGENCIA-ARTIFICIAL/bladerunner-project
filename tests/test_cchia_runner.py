# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The CCHIA runner: a new --output, a minimal environment and a deadline that kills the tree."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import psutil
import pytest

from bladerunner.cchia import runner
from tests.cchia_fakes import fake_config

# On POSIX an explicit LC_ALL keeps the child interpreter from coercing the C locale itself
# (PEP 538 would add LC_CTYPE). TMP, TEMP and TMPDIR point at the run's private temp dir.
ALLOWED = {"PATH", "SYSTEMROOT", "KUBECONFIG", "TMP", "TEMP", "TMPDIR"} | (
    set() if os.name == "nt" else {"LC_ALL"}
)


def _alive(pids: list[int]) -> list[int]:
    found = []
    for pid in pids:
        try:
            if psutil.Process(pid).status() != psutil.STATUS_ZOMBIE:
                found.append(pid)
        except psutil.NoSuchProcess:
            pass
    return found


def _wait_gone(pids: list[int], until: float) -> list[int]:
    while time.monotonic() < until and _alive(pids):
        time.sleep(0.05)
    return _alive(pids)


def test_an_existing_output_aborts_without_running(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    output = tmp_path / "out"
    output.mkdir()
    result = runner.run(config, output, "agents")
    assert result.outcome == "output_exists"
    assert list(output.iterdir()) == []


def test_each_run_creates_its_output_new(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    output = tmp_path / "out"
    result = runner.run(config, output, "agents")
    assert result.outcome == "completed"
    assert result.returncode == 0
    assert (output / "seen.json").is_file()
    if os.name != "nt":
        assert output.stat().st_mode & 0o777 == 0o700


def test_the_child_environment_holds_only_the_allowed_variables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BR_PARENT_ONLY", "must-not-leak")
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("", encoding="utf-8")
    config = fake_config(tmp_path / "fake", "env", kubeconfig=kubeconfig)
    output = tmp_path / "out"
    assert runner.run(config, output, "agents").outcome == "completed"
    env = json.loads((output / "seen.json").read_text(encoding="utf-8"))["env"]
    assert {key.upper() for key in env} <= ALLOWED
    assert env["KUBECONFIG"] == str(kubeconfig)
    assert "PYTHONUTF8" not in env
    if os.name != "nt":
        assert env.get("LC_ALL") == "C.UTF-8"
    assert "BR_PARENT_ONLY" not in env


def test_the_argv_is_isolated_and_names_the_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, digest = _fake_kubectl(tmp_path)
    monkeypatch.setattr(runner, "pinned_kubectl_sha256", lambda: digest)
    config = fake_config(
        tmp_path / "fake",
        "env",
        collectors=("kubectl-rbac", "kubectl-workloads"),
        collector_timeout_s=7,
        kubectl=binary,
    )
    output = tmp_path / "out"
    assert runner.run(config, output, "agents").outcome == "completed"
    seen = json.loads((output / "seen.json").read_text(encoding="utf-8"))
    argv = seen["argv"][1:]
    assert argv[0] == "compile"
    target = Path(argv[argv.index("--target") + 1])
    assert Path(argv[argv.index("--output") + 1]) == output
    assert argv[argv.index("--kube-namespace") + 1] == "agents"
    assert argv[argv.index("--collector-timeout") + 1] == "7"
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--collector"] == [
        "kubectl-rbac",
        "kubectl-workloads",
    ]
    assert Path(seen["cwd"]).resolve() == target.parent.resolve()
    assert Path(seen["cwd"]).resolve() not in (output.resolve(), Path.cwd().resolve())


def test_no_collector_runs_unless_asked(tmp_path: Path) -> None:
    output = tmp_path / "out"
    assert (
        runner.run(fake_config(tmp_path / "fake", "env"), output, "agents").outcome == "completed"
    )
    argv = json.loads((output / "seen.json").read_text(encoding="utf-8"))["argv"]
    assert "--collector" not in argv


def test_the_argv_starts_with_an_isolated_interpreter(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    argv = runner.build_argv(config, tmp_path / "out", tmp_path / "target", "agents")
    assert argv[:6] == [str(config.python), "-I", "-B", "-X", "utf8", str(config.entry)]


@pytest.mark.parametrize("collector", ["gh-repo-security", "kubectl-rbac --all", ""])
def test_an_unknown_collector_is_refused(tmp_path: Path, collector: str) -> None:
    with pytest.raises(ValueError):
        fake_config(tmp_path / "fake", "env", collectors=(collector,))


def test_a_deadline_kills_the_whole_tree(tmp_path: Path) -> None:
    deadline = 2.0
    config = fake_config(tmp_path / "fake", "sleeper", deadline_s=deadline)
    output = tmp_path / "out"
    started = time.monotonic()
    result = runner.run(config, output, "agents")
    assert result.outcome == "timeout"
    pids = json.loads((output / "pids.json").read_text(encoding="utf-8"))
    assert len(pids) == 2
    assert _wait_gone(pids, started + deadline + 1) == []


def test_a_finished_run_leaves_no_straggler(tmp_path: Path) -> None:
    output = tmp_path / "out"
    result = runner.run(fake_config(tmp_path / "fake", "straggler"), output, "agents")
    assert result.outcome == "completed"
    pids = json.loads((output / "pids.json").read_text(encoding="utf-8"))
    assert _wait_gone(pids, time.monotonic() + 1) == []


def test_a_failing_cchia_is_reported_as_failed(tmp_path: Path) -> None:
    result = runner.run(fake_config(tmp_path / "fake", "fail"), tmp_path / "out", "agents")
    assert result.outcome == "failed"
    assert result.returncode == 3


def test_an_interpreter_that_cannot_start_is_not_started(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env", python=tmp_path / "missing-python")
    assert runner.run(config, tmp_path / "out", "agents").outcome == "not_started"


def test_an_output_whose_parent_is_missing_is_not_started(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    assert runner.run(config, tmp_path / "no" / "out", "agents").outcome == "not_started"


@pytest.mark.parametrize(
    "overrides",
    [{"collector_timeout_s": 0}, {"collector_timeout_s": 301}, {"deadline_s": 0.0}],
)
def test_limits_out_of_range_are_refused(tmp_path: Path, overrides: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        fake_config(tmp_path / "fake", "env", **overrides)


class _Process:
    pid = 4242
    _handle = 77


def test_the_process_group_kills_the_group_with_sigkill() -> None:
    calls: list[tuple[int, int]] = []
    group = runner.ProcessGroup(killpg=lambda pid, sig: calls.append((pid, sig)))
    assert group.popen_kwargs == {"start_new_session": True}
    group.attach(_Process())  # type: ignore[arg-type]
    group.kill(_Process())  # type: ignore[arg-type]
    group.close()
    assert calls == [(4242, int(getattr(runner.signal, "SIGKILL", 9)))]


def test_the_process_group_ignores_a_group_already_gone() -> None:
    def gone(pid: int, sig: int) -> None:
        raise ProcessLookupError(pid)

    runner.ProcessGroup(killpg=gone).kill(_Process())  # type: ignore[arg-type]


class _Kernel32:
    """Records the calls a JobObject makes; each result can be set to fail."""

    def __init__(self, **results: int) -> None:
        self.calls: list[tuple[str, tuple[object, ...]]] = []
        defaults = {"CreateJobObjectW": 5, "SetInformationJobObject": 1}
        defaults |= {"AssignProcessToJobObject": 1, "TerminateJobObject": 1, "CloseHandle": 1}
        for name, value in {**defaults, **results}.items():
            setattr(self, name, self._recorder(name, value))

    def _recorder(self, name: str, value: int):  # type: ignore[no-untyped-def]
        def call(*args: object) -> int:
            self.calls.append((name, args))
            return value

        return call

    def names(self) -> list[str]:
        return [name for name, _ in self.calls]


def test_the_job_object_kills_on_close_and_on_kill() -> None:
    kernel = _Kernel32()
    job = runner.JobObject(kernel)
    assert job.popen_kwargs == {}
    job.attach(_Process())  # type: ignore[arg-type]
    job.kill(_Process())  # type: ignore[arg-type]
    job.close()
    job.close()
    assert kernel.names() == [
        "CreateJobObjectW",
        "SetInformationJobObject",
        "AssignProcessToJobObject",
        "TerminateJobObject",
        "CloseHandle",
    ]
    assert kernel.calls[1][1][1] == 9  # JobObjectExtendedLimitInformation
    assert kernel.calls[2][1] == (5, 77)


def test_a_job_object_that_cannot_be_created_raises() -> None:
    with pytest.raises(OSError):
        runner.JobObject(_Kernel32(CreateJobObjectW=0))


def test_a_job_object_without_its_limits_is_closed_and_raises() -> None:
    kernel = _Kernel32(SetInformationJobObject=0)
    with pytest.raises(OSError):
        runner.JobObject(kernel)
    assert kernel.names()[-1] == "CloseHandle"


def test_a_process_that_cannot_join_the_job_raises() -> None:
    job = runner.JobObject(_Kernel32(AssignProcessToJobObject=0))
    with pytest.raises(OSError):
        job.attach(_Process())  # type: ignore[arg-type]


def test_a_tree_that_cannot_be_built_means_not_started(tmp_path: Path) -> None:
    def broken() -> runner.ProcessTree:
        raise OSError("no job")

    config = fake_config(tmp_path / "fake", "env")
    result = runner.run(config, tmp_path / "out", "agents", tree_factory=broken)
    assert result.outcome == "not_started"
    assert not (tmp_path / "out" / "seen.json").exists()


def test_a_child_that_cannot_join_the_tree_is_killed_and_not_trusted(tmp_path: Path) -> None:
    killed: list[int] = []

    class Refusing:
        def __init__(self) -> None:
            self.popen_kwargs: dict[str, object] = {}

        def attach(self, process: object) -> None:
            raise OSError("cannot attach")

        def kill(self, process: object) -> None:
            killed.append(1)

        def close(self) -> None:
            killed.append(2)

    config = fake_config(tmp_path / "fake", "sleeper")
    result = runner.run(config, tmp_path / "out", "agents", tree_factory=Refusing)
    assert result.outcome == "not_started"
    assert killed == [1, 2]


def test_the_default_tree_matches_the_platform() -> None:
    tree = runner.default_tree()
    try:
        expected = runner.JobObject if os.name == "nt" else runner.ProcessGroup
        assert isinstance(tree, expected)
    finally:
        tree.close()


# --- Fix round 1: I1 (descendants in their own session), I2 (never raise), I3 (pinned kubectl) ---

KUBECTL_NAME = "kubectl.exe" if os.name == "nt" else "kubectl"


def _fake_kubectl(tmp_path: Path) -> tuple[Path, str]:
    binary = tmp_path / "kubectl-src" / KUBECTL_NAME
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_bytes(b"not a real kubectl")
    return binary, hashlib.sha256(binary.read_bytes()).hexdigest()


def _base_path() -> list[str]:
    entries = [str(Path(sys.executable).parent)]
    if os.name == "nt":
        entries.append(str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"))
    return entries


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the /proc sweep is Linux only")
def test_a_deadline_kills_a_worker_that_left_the_group(tmp_path: Path) -> None:
    deadline = 2.0
    config = fake_config(tmp_path / "fake", "setsid_sleeper", deadline_s=deadline)
    output = tmp_path / "out"
    started = time.monotonic()
    assert runner.run(config, output, "agents").outcome == "timeout"
    pids = json.loads((output / "pids.json").read_text(encoding="utf-8"))
    assert _wait_gone(pids, started + deadline + 1) == []


def test_the_group_kill_first_kills_every_descendant_in_the_snapshot() -> None:
    events: list[tuple[str, int]] = []
    tables = iter([[(10, 1), (11, 10), (12, 11), (13, 99), (14, 12)], []])
    group = runner.ProcessGroup(
        killpg=lambda pid, sig: events.append(("killpg", pid)),
        processes=lambda: next(tables, []),
        kill=lambda pid, sig: events.append(("kill", pid)),
    )
    group.kill(_Process())  # type: ignore[arg-type]
    assert ("killpg", 4242) in events
    assert [pid for kind, pid in events if kind == "kill"] == []  # pid 4242 has no descendant
    events.clear()

    class Root:
        pid = 10

    tables = iter([[(10, 1), (11, 10), (12, 11), (13, 99), (14, 12)], []])
    group.kill(Root())  # type: ignore[arg-type]
    killed = [pid for kind, pid in events if kind == "kill"]
    assert sorted(killed) == [11, 12, 14]
    assert events.index(("killpg", 10)) > max(events.index(("kill", p)) for p in killed)


def test_the_sweep_ends_after_a_bounded_number_of_passes() -> None:
    scans = 0
    fresh = iter(range(1000, 100000))

    def endless() -> list[tuple[int, int]]:
        nonlocal scans
        scans += 1
        return [(next(fresh), 10)]

    group = runner.ProcessGroup(killpg=lambda p, s: None, processes=endless, kill=lambda p, s: None)

    class Root:
        pid = 10

    group.kill(Root())  # type: ignore[arg-type]
    assert 1 <= scans <= runner.MAX_KILL_PASSES


def test_a_descendant_already_gone_is_ignored() -> None:
    def gone(pid: int, sig: int) -> None:
        raise ProcessLookupError(pid)

    tables = iter([[(11, 10)], []])
    group = runner.ProcessGroup(killpg=gone, processes=lambda: next(tables, []), kill=gone)

    class Root:
        pid = 10

    group.kill(Root())  # type: ignore[arg-type]


def test_the_proc_table_reads_each_parent_from_stat(tmp_path: Path) -> None:
    (tmp_path / "123").mkdir()
    (tmp_path / "123" / "stat").write_text("123 (a) b) c) S 45 123 123 0", encoding="utf-8")
    (tmp_path / "124").mkdir()
    (tmp_path / "124" / "stat").write_text("garbage", encoding="utf-8")
    (tmp_path / "125").mkdir()  # gone before its stat was read
    (tmp_path / "self").mkdir()
    assert runner.proc_table(tmp_path) == [(123, 45)]


def test_the_proc_table_of_a_system_without_proc_is_empty(tmp_path: Path) -> None:
    assert runner.proc_table(tmp_path / "missing") == []


def test_the_runner_never_raises_once_the_output_exists(tmp_path: Path) -> None:
    class Failing:
        def __init__(self) -> None:
            self.popen_kwargs: dict[str, object] = {}

        def attach(self, process: object) -> None:
            pass

        def kill(self, process: object) -> None:
            raise PermissionError("held open")

        def close(self) -> None:
            pass

    output = tmp_path / "out"
    config = fake_config(tmp_path / "fake", "env")
    result = runner.run(config, output, "agents", tree_factory=Failing)
    assert result.outcome == "error"
    assert output.is_dir()


def test_collectors_without_a_pinned_kubectl_are_refused(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env", collectors=("kubectl-rbac",))
    result = runner.run(config, tmp_path / "out", "agents")
    assert (result.outcome, result.reason) == ("not_started", "kubectl_not_pinned")
    assert not (tmp_path / "out" / "seen.json").exists()


def test_a_kubectl_with_another_sha256_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, _ = _fake_kubectl(tmp_path)
    monkeypatch.setattr(runner, "pinned_kubectl_sha256", lambda: "0" * 64)
    config = fake_config(
        tmp_path / "fake",
        "env",
        collectors=("kubectl-rbac",),
        kubectl=binary,
    )
    result = runner.run(config, tmp_path / "out", "agents")
    assert (result.outcome, result.reason) == ("not_started", "kubectl_sha256_mismatch")
    assert not (tmp_path / "out" / "seen.json").exists()


def test_with_collectors_path_is_the_private_kubectl_copy_and_the_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary, digest = _fake_kubectl(tmp_path)
    monkeypatch.setattr(runner, "pinned_kubectl_sha256", lambda: digest)
    config = fake_config(
        tmp_path / "fake",
        "env",
        collectors=("kubectl-rbac",),
        kubectl=binary,
    )
    output = tmp_path / "out"
    assert runner.run(config, output, "agents").outcome == "completed"
    entries = json.loads((output / "seen.json").read_text(encoding="utf-8"))["env"]["PATH"]
    entries = entries.split(os.pathsep)
    assert entries[1:] == _base_path()
    copy = Path(entries[0]) / KUBECTL_NAME
    assert Path(entries[0]).is_absolute() and Path(entries[0]) != binary.parent
    assert all(e and e != "." and Path(e).is_absolute() for e in entries)
    assert r"C:\bin" not in entries
    assert not copy.exists()  # private to the run, removed with it


def test_without_collectors_path_is_only_the_interpreter(tmp_path: Path) -> None:
    output = tmp_path / "out"
    assert (
        runner.run(fake_config(tmp_path / "fake", "env"), output, "agents").outcome == "completed"
    )
    env = json.loads((output / "seen.json").read_text(encoding="utf-8"))["env"]
    assert env["PATH"].split(os.pathsep) == _base_path()


def test_a_cycle_in_the_process_table_ends() -> None:
    assert runner._descendants(10, [(11, 10), (10, 11), (12, 11), (12, 11)]) == {11, 12}


# --- Final-review wave: I-2 (a private temp dir), N1 (-X utf8, not PYTHONUTF8) ---

TEMP_VARS = ("TMP", "TEMP", "TMPDIR")


def test_the_child_temp_dir_is_private_to_the_run(tmp_path: Path) -> None:
    output = tmp_path / "out"
    assert (
        runner.run(fake_config(tmp_path / "fake", "env"), output, "agents").outcome == "completed"
    )
    seen = json.loads((output / "seen.json").read_text(encoding="utf-8"))
    work = Path(seen["cwd"]).resolve()
    for name in TEMP_VARS:
        value = Path(seen["env"][name]).resolve()
        assert value.parent == work, name
        assert value != Path(tempfile.gettempdir()).resolve()
    assert not work.exists()  # removed with the run


def test_utf8_mode_comes_from_the_argv_not_the_environment(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    argv = runner.build_argv(config, tmp_path / "out", tmp_path / "target", "agents")
    assert argv[:6] == [str(config.python), "-I", "-B", "-X", "utf8", str(config.entry)]


# --- TASK-014 E7b: the kubectl pin is the repository's, never the caller's ------------------------


def test_the_caller_cannot_give_the_kubectl_pin(tmp_path: Path) -> None:
    binary, digest = _fake_kubectl(tmp_path)
    with pytest.raises(TypeError):
        fake_config(tmp_path / "fake", "env", kubectl=binary, kubectl_sha256=digest)


def _k8s_pins() -> Any:
    import importlib.util

    script = Path(__file__).resolve().parents[1] / "scripts" / "k8s_pins.py"
    spec = importlib.util.spec_from_file_location("k8s_pins_for_runner", script)
    assert spec is not None and spec.loader is not None
    pins = importlib.util.module_from_spec(spec)
    sys.modules["k8s_pins_for_runner"] = pins
    spec.loader.exec_module(pins)
    return pins


def test_the_runner_takes_the_kubectl_pin_from_its_packaged_data() -> None:
    """The pin is a JSON file shipped with the package, the same as
    scripts/k8s_pins.py gives; the runner never runs a file found by a path."""
    pins = _k8s_pins()
    packaged = Path(runner.__file__).with_name("k8s_pins.json")
    assert runner.PINS_FILE == packaged
    assert json.loads(packaged.read_text("utf-8")) == pins.cchia_pins()
    assert runner.pinned_kubectl_sha256() == pins.kubectl_sha256()
    assert runner.pinned_kubectl_sha256("linux") == pins.kubectl_sha256("linux")
    assert runner.pinned_kubectl_sha256("windows") == pins.kubectl_sha256("windows")
    source = Path(runner.__file__).read_text("utf-8")
    assert "spec_from_file_location" not in source and "exec_module" not in source
    assert not hasattr(runner, "PINS_SCRIPT")


def test_the_packaged_pin_ships_in_the_wheel() -> None:
    pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text("utf-8")
    assert '"bladerunner.cchia" = ["k8s_pins.json"]' in pyproject


@pytest.mark.parametrize(
    "content",
    ["", "not json", "[]", '{"kubectl": {}}', '{"kubectl": {"linux-amd64": "sha256:12"}}'],
)
def test_a_packaged_pin_out_of_shape_is_no_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str
) -> None:
    pin_file = tmp_path / "k8s_pins.json"
    pin_file.write_text(content, encoding="utf-8")
    monkeypatch.setattr(runner, "PINS_FILE", pin_file)
    assert runner.pinned_kubectl_sha256("linux") is None


def test_without_the_pins_script_collectors_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A deployment without the packaged pin file has no pin: the
    collectors are refused before anything starts, whatever kubectl the caller names."""
    binary, _ = _fake_kubectl(tmp_path)
    monkeypatch.setattr(runner, "PINS_FILE", tmp_path / "absent" / "k8s_pins.json")
    assert runner.pinned_kubectl_sha256() is None
    config = fake_config(tmp_path / "fake", "env", collectors=("kubectl-rbac",), kubectl=binary)
    result = runner.run(config, tmp_path / "out", "agents")
    assert (result.outcome, result.reason) == ("not_started", "kubectl_not_pinned")
    assert not (tmp_path / "out").exists()


# --- TASK-034 (ADR-017 item 6): an abort kills the run and never waits for it ---------------


def test_a_cancelled_run_kills_its_tree_at_once(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "sleeper", deadline_s=60.0)
    output = tmp_path / "out"
    cancel = threading.Event()
    pids_file = output / "pids.json"

    def cancel_once_started() -> None:
        until = time.monotonic() + 30
        while not pids_file.exists() and time.monotonic() < until:
            time.sleep(0.02)
        cancel.set()

    threading.Thread(target=cancel_once_started, daemon=True).start()
    started = time.monotonic()
    result = runner.run(config, output, "agents", cancel=cancel)
    assert result.outcome == "cancelled"
    assert time.monotonic() - started < 30  # not the 60 s deadline
    pids = json.loads(pids_file.read_text(encoding="utf-8"))
    assert _wait_gone(pids, time.monotonic() + 3) == []


def test_a_run_cancelled_before_it_starts_starts_nothing(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "env")
    cancel = threading.Event()
    cancel.set()
    result = runner.run(config, tmp_path / "out", "agents", cancel=cancel)
    assert result.outcome == "cancelled"
    assert not (tmp_path / "out" / "seen.json").exists()


# --- Fix round (Le-A security m-2): the output has a byte limit, enforced while it runs ---


def test_an_output_over_the_byte_limit_is_killed_and_too_large(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "flood", max_output_bytes=1 << 20)
    began = time.monotonic()
    done = runner.run(config, tmp_path / "out", "agents")
    assert done.outcome == "output_too_large"
    assert time.monotonic() - began < 10  # killed well before its 120 s


def test_a_completed_run_over_the_byte_limit_is_too_large(tmp_path: Path) -> None:
    config = fake_config(
        tmp_path / "fake", "big_assessment", assessment={}, max_output_bytes=100_000
    )
    assert runner.run(config, tmp_path / "out", "agents").outcome == "output_too_large"


def test_the_byte_limit_must_be_a_positive_integer(tmp_path: Path) -> None:
    for bad in (0, -1, 1.5, True):
        with pytest.raises(ValueError):
            fake_config(tmp_path / "fake", "env", max_output_bytes=bad)


# --- Fix round 2 (Le-A security N-2, R-m2): files counted too, measured apart from the cancel ---


def test_an_output_over_the_file_limit_is_killed_and_too_large(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "many_files", max_output_files=200)
    began = time.monotonic()
    done = runner.run(config, tmp_path / "out", "agents")
    assert done.outcome == "output_too_large"
    assert time.monotonic() - began < 10  # killed well before its 120 s


def test_the_temp_folder_counts_toward_the_limit(tmp_path: Path) -> None:
    config = fake_config(tmp_path / "fake", "tmp_flood", max_output_bytes=1 << 20)
    began = time.monotonic()
    assert runner.run(config, tmp_path / "out", "agents").outcome == "output_too_large"
    assert time.monotonic() - began < 10


def test_the_file_limit_must_be_a_positive_integer(tmp_path: Path) -> None:
    for bad in (0, -1, 1.5, True):
        with pytest.raises(ValueError):
            fake_config(tmp_path / "fake", "env", max_output_files=bad)


def test_the_file_limit_is_the_evidences(tmp_path: Path) -> None:
    from bladerunner.hunt import evidence

    assert runner.MAX_OUTPUT_FILES == evidence._MAX_CCHIA_FILES


def test_an_unreadable_folder_is_over_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder the measure cannot read is never counted as empty: it is a gap, over the limit."""
    (tmp_path / "out" / "hidden").mkdir(parents=True)
    (tmp_path / "out" / "a.json").write_text("{}", encoding="utf-8")
    assert not runner.over_limits([tmp_path / "out"], 1 << 20, 100)
    real = os.scandir

    def scandir(path: Any) -> Any:
        if Path(path).name == "hidden":
            raise PermissionError("chmod 000")
        return real(path)

    monkeypatch.setattr(runner.os, "scandir", scandir)
    assert runner.over_limits([tmp_path / "out"], 1 << 20, 100)


def test_the_measure_stops_at_the_file_limit(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    for n in range(30):
        (out / f"e{n}").touch()
    assert not runner.over_limits([out], 1 << 20, 30)
    assert runner.over_limits([out], 1 << 20, 29)
    assert runner.over_limits([out], 10, 100) is False
    (out / "big").write_bytes(b"x" * 11)
    assert runner.over_limits([out], 10, 100)


def test_a_cancel_is_honoured_while_the_output_is_measured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The measure runs apart from the loop that watches the cancel: a slow walk never delays
    the abort."""

    def slow(paths: Any, max_bytes: int, max_files: int) -> bool:
        time.sleep(3)
        return False

    monkeypatch.setattr(runner, "over_limits", slow)
    config = fake_config(tmp_path / "fake", "sleeper", deadline_s=60.0)
    output = tmp_path / "out"
    cancel = threading.Event()
    pids_file = output / "pids.json"
    cancelled_at: list[float] = []

    def cancel_once_started() -> None:
        until = time.monotonic() + 30
        while not pids_file.exists() and time.monotonic() < until:
            time.sleep(0.02)
        time.sleep(0.4)  # a measure is under way by now
        cancelled_at.append(time.monotonic())
        cancel.set()

    threading.Thread(target=cancel_once_started, daemon=True).start()
    result = runner.run(config, output, "agents", cancel=cancel)
    assert result.outcome == "cancelled"
    assert time.monotonic() - cancelled_at[0] < 1.0


# --- Fix round 3 (Le-A security re-review 3: N-6) ---


@pytest.mark.parametrize("kind", ["cwd_flood", "target_flood"])
def test_the_working_folder_and_the_target_count_toward_the_limit(
    tmp_path: Path, kind: str
) -> None:
    """N-6: what CCHIA writes by relative paths (its working directory) or in ``--target`` is
    measured as its output and temp folder are."""
    config = fake_config(tmp_path / "fake", kind, max_output_bytes=1 << 20)
    began = time.monotonic()
    assert runner.run(config, tmp_path / "out", "agents").outcome == "output_too_large"
    assert time.monotonic() - began < 10


def test_the_removal_of_the_working_folder_has_a_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """N-6: the run's folders are removed as a refused output is, within a deadline; what is
    left past it stays, logged, and the run still answers."""
    import shutil

    real_rmtree, release = shutil.rmtree, threading.Event()

    def slow(path: Any, *args: Any, **kwargs: Any) -> None:
        release.wait(10)
        real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", slow)
    monkeypatch.setattr(runner, "CLEANUP_S", 0.3, raising=False)
    output = tmp_path / "out"
    began = time.monotonic()
    result = runner.run(fake_config(tmp_path / "fake", "env"), output, "agents")
    took = time.monotonic() - began
    release.set()
    assert result.outcome == "completed"
    assert took < 5
    work = Path(json.loads((output / "seen.json").read_text(encoding="utf-8"))["cwd"]).parent
    until = time.monotonic() + 5
    while work.exists() and time.monotonic() < until:  # the removal goes on after its deadline
        time.sleep(0.05)
    assert not work.exists()
