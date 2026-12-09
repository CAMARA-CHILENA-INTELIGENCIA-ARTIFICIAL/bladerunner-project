# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from bladerunner.approval import sshsig
from bladerunner.core.events import Event, EventKind
from tests.sshsig_fakes import plant_fake_ssh_keygen


@pytest.fixture
def untrusted_ssh_keygen(tmp_path: Path) -> Iterator[Path]:
    """Configure a planted ``ssh-keygen`` that fails the trust check: on POSIX it is not owned by
    root and sits in a temporary folder, on Windows it is outside the Windows directory."""
    fake = plant_fake_ssh_keygen(tmp_path / "untrusted-bin")
    sshsig.configure(fake)
    yield fake
    sshsig._forget_binary()


@pytest.fixture
def normal_event() -> Event:
    return Event(
        kind=EventKind.PROCESS,
        source="test",
        agent_id="a1",
        data={"cpu_percent": 10, "mem_bytes": 1_000_000, "open_files": 3, "connections": 1},
    )


@pytest.fixture
def anomalous_event() -> Event:
    return Event(
        kind=EventKind.PROCESS,
        source="test",
        agent_id="a1",
        data={"cpu_percent": 99, "connections": 500},
    )


@pytest.fixture
def ssh_keygen() -> str:
    """Path of the real, trusted ssh-keygen: the fixed path of this OS (never PATH). Fails (never
    skips) when it is missing or fails the trust check or the version probe."""
    return _trusted_ssh_keygen()


def _trusted_ssh_keygen() -> str:
    found = sshsig.configured_path()
    if found is None or not sshsig.tool_trusted():
        pytest.fail(f"ssh-keygen is required for these tests and {found} is missing or untrusted")
    return found


@pytest.fixture
def ed25519_key(ssh_keygen: str):  # type: ignore[no-untyped-def]
    """Factory: generate an unencrypted ed25519 key pair at tmp_path / name."""

    def make(tmp_path: Path, name: str) -> Path:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [ssh_keygen, "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(path)],
            check=True,
            capture_output=True,
        )
        return path

    return make


APPROVAL_PRINCIPALS = ("alice@operator", "carol@security", "dave@security", "mallory@operator")


@pytest.fixture(scope="session")
def approval_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """One real ed25519 key per test principal, made once. Fails (never skips) without ssh-keygen."""
    found = _trusted_ssh_keygen()
    folder = tmp_path_factory.mktemp("approval-keys")
    keys = {}
    for principal in APPROVAL_PRINCIPALS:
        path = folder / principal.split("@")[0]
        subprocess.run(
            [found, "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(path)],
            check=True,
            capture_output=True,
        )
        keys[principal] = path
    return keys
