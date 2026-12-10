# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The CCHIA runner: a new --output, a minimal environment and a deadline that kills the tree."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import psutil
import pytest

from bladerunner.cchia import runner
from tests.cchia_fakes import fake_config

ALLOWED = {"PATH", "SYSTEMROOT", "KUBECONFIG"}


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
    config = fake_config(tmp_path / "fake", "env", kubeconfig=kubeconfig, path="/nowhere")
    output = tmp_path / "out"
    assert runner.run(config, output, "agents").outcome == "completed"
    env = json.loads((output / "seen.json").read_text(encoding="utf-8"))["env"]
    assert {key.upper() for key in env} <= ALLOWED
    assert env["PATH"] == "/nowhere"
    assert env["KUBECONFIG"] == str(kubeconfig)
    assert "BR_PARENT_ONLY" not in env


def test_the_argv_is_isolated_and_names_the_scope(tmp_path: Path) -> None:
    config = fake_config(
        tmp_path / "fake",
        "env",
        collectors=("kubectl-rbac", "kubectl-workloads"),
        collector_timeout_s=7,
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
    assert argv[:3] == [str(config.python), "-I", str(config.entry)]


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
