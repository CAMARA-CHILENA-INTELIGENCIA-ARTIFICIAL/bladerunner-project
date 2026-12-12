# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The signer configuration of the deployment: a JSON file that the engine and verifier process
loads once at startup, before it builds an ``ApprovalVerifier``. No environment variable."""

from __future__ import annotations

import importlib
import importlib.util
import json
import logging
import os
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from types import ModuleType

import pytest

from bladerunner.approval import sshsig
from bladerunner.approval.reasons import ReasonCode
from bladerunner.approval.verifier import ApprovalRejected, ApprovalRequest
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.session import HuntSession, SessionInfo
from tests.approval_bench import SCOPE, Bench
from tests.hunt_fakes import TEST_POLICY, verify_approval
from tests.sshsig_fakes import plant_fake_ssh_keygen

Keys = dict[str, Path]
PAYLOAD = b'{"v":1,"action":"isolate"}'


def _config() -> ModuleType:
    assert importlib.util.find_spec("bladerunner.config") is not None, "bladerunner.config missing"
    return importlib.import_module("bladerunner.config")


@pytest.fixture(autouse=True)
def _fresh_binary_cache() -> Iterator[None]:
    sshsig._forget_binary()
    yield
    sshsig._forget_binary()


def _write_config(folder: Path, ssh_keygen: str) -> Path:
    path = folder / "config.json"
    path.write_text(json.dumps({"ssh_keygen": ssh_keygen}), encoding="utf-8")
    return path


def test_the_production_path_is_fixed_and_there_is_no_environment_variable() -> None:
    config = _config()
    assert str(config.SIGNER_CONFIG_PATH) == "/etc/bladerunner/signer/config.json"
    source = Path(config.__file__).read_text(encoding="utf-8")
    assert "os.environ" not in source and "getenv" not in source


def test_a_config_pointing_to_an_untrusted_binary_rejects_every_signature(
    tmp_path: Path, approval_keys: Keys
) -> None:
    config = _config()
    bench = Bench(tmp_path, approval_keys)
    request = bench.request()  # signed with the system ssh-keygen, before the startup
    fake = plant_fake_ssh_keygen(tmp_path / "untrusted-bin")
    loaded = config.start_signer(_write_config(tmp_path, str(fake)))
    assert loaded.ssh_keygen == fake
    assert sshsig.configured_path() == str(fake)
    with pytest.raises(sshsig.SshKeygenUntrusted):
        sshsig.sign(PAYLOAD, approval_keys["alice@operator"])
    for signatures in (request.signatures, (request.signatures[0],) * 2):
        with pytest.raises(ApprovalRejected) as caught:
            verify_approval(
                bench.verifier, ApprovalRequest(request.payload, signatures), bench.session
            )
        assert caught.value.reason is ReasonCode.SIGNER_TOOL_UNTRUSTED


def test_a_config_pointing_to_the_system_binary_verifies_a_real_signature(
    tmp_path: Path, ed25519_key: object
) -> None:
    config = _config()
    system = sshsig._default_path(os.name == "nt")
    assert system is not None
    config.start_signer(_write_config(tmp_path, system))
    assert sshsig.configured_path() == system
    key = ed25519_key(tmp_path, "id")  # type: ignore[operator]
    pub = key.with_name("id.pub").read_text(encoding="utf-8").split()
    signers = tmp_path / "signers"
    signers.write_text(
        f'alice@operator namespaces="{sshsig.NAMESPACE}" {pub[0]} {pub[1]}\n', encoding="utf-8"
    )
    signature = sshsig.sign(PAYLOAD, key)
    assert sshsig.verify(PAYLOAD, signature, signers, "alice@operator") is True


def test_the_startup_logs_the_config_path_and_the_binary(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = _config()
    path = _write_config(tmp_path, str(tmp_path / "bin" / "ssh-keygen"))
    with caplog.at_level(logging.INFO, logger="bladerunner.config"):
        config.start_signer(path)
    text = "\n".join(record.getMessage() for record in caplog.records)
    assert str(path) in text
    assert str(tmp_path / "bin" / "ssh-keygen") in text


def test_a_missing_config_stops_the_startup(tmp_path: Path) -> None:
    config = _config()
    before = sshsig.configured_path()
    with pytest.raises(config.SignerConfigError):
        config.start_signer(tmp_path / "absent" / "config.json")
    assert sshsig.configured_path() == before  # nothing was configured


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[]",
        b'"/usr/bin/ssh-keygen"',
        b"{}",
        b'{"ssh_keygen": 7}',
        b'{"ssh_keygen": ""}',
        b'{"ssh_keygen": "ssh-keygen"}',
        b'{"ssh_keygen": "relative/ssh-keygen"}',
        b'{"ssh_keygen": "/usr/bin/ssh-keygen", "extra": 1}',
        b'{"ssh_keygen": "/usr/bin/a", "ssh_keygen": "/usr/bin/ssh-keygen"}',
        b'{"ssh_keygen": "/usr/bin/ssh\\u0000keygen"}',
        b'\xef\xbb\xbf{"ssh_keygen": "/usr/bin/ssh-keygen"}',
        b"\xff\xfe",
        b'{"ssh_keygen": "/usr/bin/ssh-keygen"' + b" " * 5000 + b"}",
    ],
)
def test_a_malformed_config_stops_the_startup(data: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config()
    monkeypatch.setattr(config, "_read", lambda path: data)
    if os.name == "nt":
        data = data.replace(b'"/usr/bin/', b'"C:\\\\usr\\\\bin\\\\')
        monkeypatch.setattr(config, "_read", lambda path: data)
    before = sshsig.configured_path()
    with pytest.raises(config.SignerConfigError):
        config.start_signer(Path("/etc/bladerunner/signer/config.json"))
    assert sshsig.configured_path() == before


def test_a_well_formed_config_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config()
    binary = (
        "C:\\Windows\\System32\\OpenSSH\\ssh-keygen.exe"
        if os.name == "nt"
        else ("/usr/bin/ssh-keygen")
    )
    monkeypatch.setattr(config, "_read", lambda path: json.dumps({"ssh_keygen": binary}).encode())
    loaded = config.load_signer_config(Path("/etc/bladerunner/signer/config.json"))
    assert loaded.ssh_keygen == Path(binary)
    assert loaded.config_path == Path("/etc/bladerunner/signer/config.json")


def test_the_config_path_is_recorded_in_session_json(tmp_path: Path) -> None:
    assert "signer_config" in SessionInfo.model_fields, "SessionInfo has no signer_config"
    recorded = "/etc/bladerunner/signer/config.json"
    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: EvidenceStore(tmp_path, info),
        policy=TEST_POLICY,
        signer_config=recorded,  # type: ignore[call-arg]
    )
    body = json.loads((tmp_path / session.info.session_id / "session.json").read_bytes())
    assert body["signer_config"] == recorded


def test_a_session_without_a_signer_config_records_none(tmp_path: Path) -> None:
    assert "signer_config" in SessionInfo.model_fields, "SessionInfo has no signer_config"
    session = HuntSession(
        SCOPE,
        timedelta(hours=1),
        opened_by="ana",
        open_recorder=lambda info: EvidenceStore(tmp_path, info),
        policy=TEST_POLICY,
    )
    body = json.loads((tmp_path / session.info.session_id / "session.json").read_bytes())
    assert body["signer_config"] is None
