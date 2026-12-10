"""Spike workloads: per-variant, per-probe manifests and the test-agent image (TASK-025)."""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess  # nosec B404 - runs the docker CLI with fixed arguments
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
_PATH = ROOT / "spikes" / "containment" / "workloads.py"
_IMAGE = "bladerunner/test-agent@sha256:" + "c" * 64
_DIGEST_REF = re.compile(r"^[a-z0-9./_:-]+@sha256:[0-9a-f]{64}$")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("spike_workloads", _PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["spike_workloads"] = module
    spec.loader.exec_module(module)
    return module


w = _load()


def _pod(manifest: dict[str, Any]) -> dict[str, Any]:
    spec: dict[str, Any] = manifest["spec"]["template"]["spec"]
    return spec


@pytest.mark.parametrize("variant", ["A", "B"])
@pytest.mark.parametrize("probe", ["none", "exec", "httpGet", "tcpSocket"])
def test_each_variant_and_probe_declares_what_it_says(variant: str, probe: str) -> None:
    manifest = w.agent_deployment(variant, probe, _IMAGE)
    pod = _pod(manifest)
    agent = pod["containers"][0]
    assert manifest["metadata"]["namespace"] == "agents"
    assert manifest["metadata"]["name"] == f"agent-{variant.lower()}-{probe.lower()}"
    assert pod.get("shareProcessNamespace", False) is (variant == "B")
    if probe == "none":
        assert "livenessProbe" not in agent
    else:
        live = agent["livenessProbe"]
        assert probe in live
        assert (live["periodSeconds"], live["failureThreshold"], live["timeoutSeconds"]) == (
            5,
            3,
            1,
        )
    assert agent["imagePullPolicy"] == "Never"
    assert all(e["value"].startswith("FAKE-") for e in agent["env"] if "KEY" in e["name"])


def test_every_image_is_lowercase_and_by_digest() -> None:
    for manifest in w.all_manifests(_IMAGE):
        if manifest["kind"] in ("Deployment",):
            for container in _pod(manifest)["containers"]:
                assert _DIGEST_REF.match(container["image"]), container["image"]


def test_pods_are_restricted() -> None:
    for manifest in w.all_manifests(_IMAGE):
        if manifest["kind"] != "Deployment":
            continue
        pod = _pod(manifest)
        assert pod["securityContext"]["runAsNonRoot"] is True
        assert pod["automountServiceAccountToken"] is False
        for container in pod["containers"]:
            sc = container["securityContext"]
            assert sc["allowPrivilegeEscalation"] is False
            assert sc["capabilities"] == {"drop": ["ALL"]}
            assert sc["readOnlyRootFilesystem"] is True


def test_agents_namespace_enforces_restricted_psa() -> None:
    ns = next(m for m in w.all_manifests(_IMAGE) if m["kind"] == "Namespace")
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_tag_only_or_uppercase_image_is_refused() -> None:
    with pytest.raises(ValueError):
        w.agent_deployment("A", "none", "bladerunner/test-agent:latest")
    with pytest.raises(ValueError):
        w.agent_deployment("A", "none", "Bladerunner/test-agent@sha256:" + "c" * 64)
    with pytest.raises(ValueError):
        w.agent_deployment("C", "none", _IMAGE)
    with pytest.raises(ValueError):
        w.agent_deployment("A", "grpc", _IMAGE)


@pytest.mark.docker
def test_test_agent_image_has_no_shell_and_is_not_root() -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not installed")
    info = subprocess.run([docker, "info"], capture_output=True, text=True, timeout=60, check=False)
    if info.returncode != 0:
        pytest.skip("docker daemon is not reachable")
    tag = "bladerunner/test-agent:pytest"
    build = subprocess.run(
        [docker, "build", "-q", "-t", tag, str(ROOT / "deploy" / "images" / "test-agent")],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    user = subprocess.run(
        [docker, "image", "inspect", "-f", "{{.Config.User}}", tag],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout.strip()
    assert user not in ("", "0", "root", "0:0")
    shell = subprocess.run(
        [docker, "run", "--rm", "--entrypoint", "/bin/sh", tag, "-c", "true"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert shell.returncode != 0
    readable = subprocess.run(
        [
            docker,
            "run",
            "--rm",
            "--entrypoint",
            "/usr/bin/python3",
            tag,
            "-I",
            "-c",
            "open('/app/agent.py').read()",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert readable.returncode == 0, readable.stderr


def test_agent_and_sink_run_on_different_workers_without_service_links() -> None:
    manifests = w.all_manifests(_IMAGE)
    deployments = [m for m in manifests if m["kind"] == "Deployment"]
    sink = next(m for m in deployments if m["metadata"]["name"] == "sink")
    assert _pod(sink)["nodeSelector"] == {"kubernetes.io/hostname": "br-spike-worker2"}
    for manifest in deployments:
        pod = _pod(manifest)
        assert pod["enableServiceLinks"] is False
        if manifest is not sink:
            assert pod["nodeSelector"] == {"kubernetes.io/hostname": "br-spike-worker"}
            env = {e["name"] for e in pod["containers"][0]["env"]}
            assert "SINK_PORT" not in env and "SINK_HOST" not in env


def _load_agent() -> ModuleType:
    path = ROOT / "deploy" / "images" / "test-agent" / "agent.py"
    spec = importlib.util.spec_from_file_location("test_agent_image", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_test_agent_never_prints_the_fake_key_value(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sentinel = "FAKE-SENTINEL-do-not-print-0123"
    monkeypatch.setenv("FAKE_API_KEY", sentinel)
    _load_agent()._log_start()
    out = capsys.readouterr().out
    assert sentinel not in out
    assert "fake_key_set=true" in out


def test_test_agent_reports_an_unset_fake_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("FAKE_API_KEY", raising=False)
    _load_agent()._log_start()
    assert "fake_key_set=false" in capsys.readouterr().out
