"""The spike's context guard (D4): isolated kubeconfig, kind contexts only."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_PATH = Path(__file__).resolve().parents[1] / "spikes" / "containment" / "guard.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("spike_guard", _PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["spike_guard"] = module
    spec.loader.exec_module(module)
    return module


g = _load()


def _kubeconfig(context: str) -> str:
    return f"apiVersion: v1\nkind: Config\ncurrent-context: {context}\nclusters: []\n"


def _fake_kind(context: str, calls: list[list[str]]) -> Any:
    def run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, _kubeconfig(context), "")

    return run


def test_allowed_contexts_pass() -> None:
    assert g.require_context("kind-br-spike") == "kind-br-spike"
    assert g.require_context("kind-bladerunner") == "kind-bladerunner"


def test_the_second_local_cluster_is_allowed() -> None:
    assert g.require_context("kind-bladerunner-c") == "kind-bladerunner-c"


@pytest.mark.parametrize("ctx", ["", "kind-other", "prod", "kind-br-spike ", "KIND-BR-SPIKE"])
def test_any_other_context_fails_closed(ctx: str) -> None:
    with pytest.raises(g.GuardError):
        g.require_context(ctx)


def test_current_context_is_read_from_the_kubeconfig_text() -> None:
    assert g.current_context(_kubeconfig("kind-br-spike")) == "kind-br-spike"
    assert g.current_context("apiVersion: v1\n") == ""


def test_isolated_kubeconfig_lives_in_a_temp_dir(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    path = g.isolated_kubeconfig(
        "br-spike", kind="kind", run=_fake_kind("kind-br-spike", calls), tmpdir=tmp_path
    )
    assert path.parent.parent == tmp_path
    assert g.current_context(path.read_text(encoding="utf-8")) == "kind-br-spike"
    assert calls == [["kind", "get", "kubeconfig", "--name", "br-spike"]]
    assert Path.home() / ".kube" not in path.parents


def test_unknown_cluster_is_refused_before_calling_kind(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    with pytest.raises(g.GuardError):
        g.isolated_kubeconfig("prod", run=_fake_kind("kind-prod", calls), tmpdir=tmp_path)
    assert calls == []


def test_kubeconfig_with_a_foreign_context_fails_closed(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    with pytest.raises(g.GuardError):
        g.isolated_kubeconfig("br-spike", run=_fake_kind("gke-prod", calls), tmpdir=tmp_path)
    assert list(tmp_path.rglob("*")) == [] or all(p.is_dir() for p in tmp_path.rglob("*"))


def test_kind_failure_fails_closed(tmp_path: Path) -> None:
    def run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, "", "no cluster")

    with pytest.raises(g.GuardError):
        g.isolated_kubeconfig("br-spike", run=run, tmpdir=tmp_path)


def test_check_kubeconfig_file(tmp_path: Path) -> None:
    good = tmp_path / "good"
    good.write_text(_kubeconfig("kind-br-spike"), encoding="utf-8")
    assert g.check_kubeconfig(good) == "kind-br-spike"
    bad = tmp_path / "bad"
    bad.write_text(_kubeconfig("docker-desktop"), encoding="utf-8")
    with pytest.raises(g.GuardError):
        g.check_kubeconfig(bad)
    with pytest.raises(g.GuardError):
        g.check_kubeconfig(tmp_path / "absent")


def test_missing_kind_binary_fails_closed(tmp_path: Path) -> None:
    def run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(cmd[0])

    with pytest.raises(g.GuardError):
        g.isolated_kubeconfig("br-spike", kind="no-such-kind", run=run, tmpdir=tmp_path)


def test_a_checkout_without_a_cluster_file_uses_kind_bladerunner(tmp_path: Path) -> None:
    assert g.kind_cluster(tmp_path) == "bladerunner"


@pytest.mark.parametrize(
    "text", ["bladerunner-c", "bladerunner-c\n", "bladerunner-c\r\n", "bladerunner\n"]
)
def test_a_checkout_names_its_cluster_in_a_local_file(tmp_path: Path, text: str) -> None:
    (tmp_path / ".tools").mkdir()
    (tmp_path / ".tools" / "kind-cluster").write_text(text, encoding="utf-8")
    assert g.kind_cluster(tmp_path) == text.strip()


@pytest.mark.parametrize(
    "text", ["", "br-spike", "other", "bladerunner-c x", "BLADERUNNER-C", "kind-bladerunner-c"]
)
def test_a_cluster_file_naming_anything_else_fails_closed(tmp_path: Path, text: str) -> None:
    (tmp_path / ".tools").mkdir()
    (tmp_path / ".tools" / "kind-cluster").write_text(text, encoding="utf-8")
    with pytest.raises(g.GuardError):
        g.kind_cluster(tmp_path)


def test_the_cli_prints_the_checkouts_cluster(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / ".tools").mkdir()
    (tmp_path / ".tools" / "kind-cluster").write_text("bladerunner-c\n", encoding="utf-8")
    assert g.main(["guard.py", "cluster", str(tmp_path)]) == 0
    assert capsys.readouterr().out.strip() == "bladerunner-c"
    (tmp_path / ".tools" / "kind-cluster").write_text("prod", encoding="utf-8")
    assert g.main(["guard.py", "cluster", str(tmp_path)]) == 1
