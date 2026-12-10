"""The spike's bash scripts: isolated kubeconfig, verified tools, digest-bound image tag."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs bash on the repo's own helper with fixed arguments
import sys
from pathlib import Path

import pytest

SPIKE = Path(__file__).resolve().parents[1] / "spikes" / "containment"
SCRIPTS = sorted(SPIKE.glob("*.sh"))

# kind subcommands that never read or write a kubeconfig, and do not accept --kubeconfig.
_KIND_NO_KUBECONFIG = ("get clusters", "get nodes", "load ", "version")


def _calls(binary: str) -> list[tuple[str, int, str]]:
    """Lines where ``"$BINARY"`` is run as a command (not passed as a value)."""
    call = re.compile(r'(^|\$\(|[|;&!]|\bthen|\bif|\bdo)\s*"\$' + binary + r'"\s')
    found = []
    for script in SCRIPTS:
        for number, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split(" #", 1)[0]
            if call.search(code):
                found.append((script.name, number, code))
    return found


def test_scripts_exist() -> None:
    names = {s.name for s in SCRIPTS}
    assert {"lib.sh", "tools.sh", "up.sh", "down.sh", "load_agent.sh", "sanity.sh"} <= names


def test_every_kind_call_that_can_touch_a_kubeconfig_carries_an_isolated_one() -> None:
    calls = _calls("KIND")
    assert calls
    for name, number, code in calls:
        after = code.split('"$KIND"', 1)[1].strip()
        if after.startswith(_KIND_NO_KUBECONFIG):
            continue
        assert "--kubeconfig" in after, f"{name}:{number}: {code.strip()}"


def test_every_kubectl_and_flux_call_names_its_context_or_kubeconfig() -> None:
    for binary in ("KUBECTL", "FLUX"):
        for name, number, code in _calls(binary):
            if f'"${binary}" version --client' in code:
                continue  # prints the client version only, talks to no cluster
            assert "--context" in code or "--kubeconfig" in code, f"{name}:{number}: {code}"


def test_no_script_calls_kind_kubectl_or_flux_bare() -> None:
    bare = re.compile(r"(^|[;&|]\s*|\$\()\s*(kind|kubectl|flux)\s")
    for script in SCRIPTS:
        for number, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            assert not bare.search(line), f"{script.name}:{number}: {line}"


def test_load_agent_binds_the_digest_ref_to_a_verified_tag() -> None:
    text = (SPIKE / "load_agent.sh").read_text(encoding="utf-8")
    tag_at = text.index("images tag")
    check_at = text.index("require_tag_target")
    assert check_at < tag_at, "the :spike target must be checked per node before tagging"
    assert "require_image_id" in text[tag_at:], "the digest ref's image ID must be checked after"
    assert "--force" not in text[tag_at : text.index("\n", tag_at)]


# --- tools.sh: behaviour of the pinned-tool resolver -------------------------------------


def _bash() -> str:
    if os.name == "nt":
        git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/bin/bash.exe"
        if git_bash.is_file():
            return str(git_bash)
        pytest.skip("Git Bash is not installed")
    found = shutil.which("bash")
    if found is None:
        pytest.skip("bash is not installed")
    return found


def _posix(path: Path) -> str:
    return path.as_posix()


def _resolve(
    tmp_path: Path, candidate: str | None, payload: bytes
) -> subprocess.CompletedProcess[str]:
    """Run ``tool demo demo <candidate>`` against a lock whose download is a file:// URL."""
    pinned = b"#!/bin/sh\necho pinned\n"
    source = tmp_path / "release" / "demo"
    source.parent.mkdir()
    source.write_bytes(payload)
    lock = tmp_path / "pins.json"
    url = source.as_uri()
    lock.write_text(
        json.dumps(
            {
                "downloads": {
                    "demo": {"url": url, "sha256": "sha256:" + hashlib.sha256(pinned).hexdigest()}
                }
            }
        ),
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "PINS": _posix(lock),
        "PYTHON": _posix(Path(sys.executable)),
        "TMPDIR": _posix(tmp_path),
    }
    # On Git Bash the resolved /tmp path is turned into a Windows path for Python.
    script = (
        f'source "{_posix(SPIKE / "tools.sh")}"; r="$(tool demo demo "$1")" || exit 1; '
        'if command -v cygpath >/dev/null; then cygpath -m "$r"; else echo "$r"; fi'
    )
    return subprocess.run(
        [_bash(), "-c", script, "resolve", candidate or ""],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


def _executable(tmp_path: Path, content: bytes) -> str:
    path = tmp_path / "candidate"
    path.write_bytes(content)
    path.chmod(0o755)
    return _posix(path)


@pytest.mark.parametrize("candidate", ["", "unpinned"])
def test_empty_or_unpinned_candidate_falls_back_to_the_pinned_download(
    tmp_path: Path, candidate: str
) -> None:
    pinned = b"#!/bin/sh\necho pinned\n"
    given = _executable(tmp_path, b"#!/bin/sh\necho other\n") if candidate else ""
    proc = _resolve(tmp_path, given, pinned)
    assert proc.returncode == 0, proc.stderr
    resolved = proc.stdout.strip().splitlines()[-1]
    assert resolved != given
    assert resolved.endswith("/demo")
    assert (
        hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
        == hashlib.sha256(pinned).hexdigest()
    )


def test_pinned_candidate_is_used_as_is(tmp_path: Path) -> None:
    pinned = b"#!/bin/sh\necho pinned\n"
    given = _executable(tmp_path, pinned)
    proc = _resolve(tmp_path, given, pinned)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == given


def test_download_with_the_wrong_hash_fails_closed(tmp_path: Path) -> None:
    proc = _resolve(tmp_path, "", b"#!/bin/sh\necho tampered\n")
    assert proc.returncode != 0
    assert "sha256" in proc.stderr
