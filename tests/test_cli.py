# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ``approve`` and ``watch`` commands, and the bytes ``HuntSession.approval_request`` makes."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Self

import pytest
from typer.testing import CliRunner

from bladerunner import cli
from bladerunner.approval import sshsig
from bladerunner.approval.payload import parse_payload
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.proposals import ProposalDraft, TargetRef
from bladerunner.hunt.session import HuntSession, Mode, Scope
from tests.hunt_fakes import TEST_POLICY, open_proposal
from tests.sshsig_fakes import HOSTILE_MARKER

runner = CliRunner()
START = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
UID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
TARGET = TargetRef(cluster="local", namespace="shop", kind="Pod", name="checkout", uid=UID)
DRAFT = ProposalDraft(
    action="quarantine",
    rung=3,
    target=TARGET,
    evidence_refs=(),
    skip_from_rung=None,
    justification_sha256=None,
)


def make_session(root: Path) -> HuntSession:
    clock = ManualClock(START, 10.0)
    session = HuntSession(
        Scope(namespace="shop", kind="Pod", name="checkout"),
        timedelta(minutes=30),
        opened_by="alice",
        open_recorder=lambda info: EvidenceStore(root, info, clock=clock),
        clock=clock,
        mode=Mode.ENFORCE,
        policy=TEST_POLICY,
    )
    session.apply(Event.PREPARE, actor="alice")
    session.apply(Event.SENSORS_READY, actor="alice")
    return session


def request_bytes(tmp_path: Path) -> bytes:
    session = make_session(tmp_path / "evidence")
    record = open_proposal(session, DRAFT, actor="engine")
    checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
    return session.approval_request(
        record.proposal_id,
        checkpoint,
        action="quarantine",
        rung=3,
        target=TARGET,
        valid_for=timedelta(minutes=5),
    )


@pytest.fixture
def request_file(tmp_path: Path) -> Path:
    path = tmp_path / "request.json"
    path.write_bytes(request_bytes(tmp_path))
    return path


def signers_for(key: Path, tmp_path: Path) -> Path:
    public = key.with_name(key.name + ".pub").read_text().split()
    signers = tmp_path / "signers"
    signers.write_text(
        f'alice@operator namespaces="bladerunner-approval" {public[0]} {public[1]}\n'
    )
    return signers


# --- HuntSession.approval_request --------------------------------------------------------


def test_approval_request_is_canonical_and_built_from_the_checkpoint(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    record = open_proposal(session, DRAFT, actor="engine")
    checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
    data = session.approval_request(
        "pr-1", checkpoint, action="quarantine", rung=3, target=TARGET,
        valid_for=timedelta(minutes=5),
    )  # fmt: skip
    payload = parse_payload(data)
    assert payload.session_id == session.info.session_id
    assert (payload.evidence.seq, payload.evidence.sha256) == (checkpoint.seq, checkpoint.sha256)
    assert payload.nonce == checkpoint.nonce
    assert payload.issued_at == "2026-01-02T03:04:05Z"
    assert payload.expires_at == "2026-01-02T03:09:05Z"
    assert payload.target == TARGET
    assert payload.session_expires_at is None


def test_approval_request_for_extend_ttl_names_the_new_expiry(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    checkpoint = session.checkpoint(actor="alice")
    new_expiry = session.info.expires_at + timedelta(minutes=10)
    data = session.approval_request(
        None, checkpoint, action="extend_ttl", rung=0,
        target=TargetRef(cluster="local", namespace="shop", kind="Pod", name="checkout", uid=UID),
        valid_for=timedelta(minutes=5), session_expires_at=new_expiry,
    )  # fmt: skip
    payload = parse_payload(data)
    assert payload.proposal_id is None
    assert payload.session_expires_at == "2026-01-02T03:44:05Z"


def test_approval_request_refuses_another_proposal_than_the_checkpoints(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    record = open_proposal(session, DRAFT, actor="engine")
    checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
    with pytest.raises(ValueError):
        session.approval_request(
            None, checkpoint, action="quarantine", rung=3, target=TARGET,
            valid_for=timedelta(minutes=5),
        )  # fmt: skip


# --- approve ----------------------------------------------------------------------------


def test_approve_signs_the_bytes_as_they_are(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 0, result.output
    signature = Path(str(request_file) + ".sig").read_bytes()
    signers = signers_for(key, tmp_path)
    assert sshsig.verify(request_file.read_bytes(), signature, signers, "alice@operator")
    assert not sshsig.verify(
        request_file.read_bytes() + b"\n", signature, signers, "alice@operator"
    )


def test_approve_prints_what_is_being_signed(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    payload = parse_payload(request_file.read_bytes())
    for text in (
        payload.session_id, "quarantine", "rung 3", "shop", "checkout", f"uid={UID}",
        f"seq={payload.evidence.seq}", payload.evidence.sha256,
        payload.issued_at, payload.expires_at,
    ):  # fmt: skip
        assert text in result.output


def test_approve_shows_the_proposal_id(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    payload = parse_payload(request_file.read_bytes())
    assert f"proposal: {payload.proposal_id}" in result.output
    assert "SKIP" not in result.output
    assert "session expires" not in result.output


def test_approve_shows_a_rung_skip_before_signing(
    tmp_path: Path, ed25519_key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = make_session(tmp_path / "evidence")
    record = open_proposal(session, DRAFT, actor="engine")
    checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
    digest = "ab" * 32
    data = session.approval_request(
        record.proposal_id, checkpoint, action="quarantine", rung=3, target=TARGET,
        valid_for=timedelta(minutes=5), skip_from_rung=1, justification_sha256=digest,
    )  # fmt: skip
    path = tmp_path / "skip.json"
    path.write_bytes(data)

    def failing(payload: bytes, key: Path) -> bytes:
        raise sshsig.SshKeygenFailed("no")

    monkeypatch.setattr(sshsig, "sign", failing)
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(path), "--key", str(key)])
    assert f"SKIP: from rung 1 to rung 3, justification sha256={digest}" in result.output
    assert result.output.index("SKIP") < result.output.index("signing failed")


def test_approve_shows_the_new_session_expiry_of_an_extension(
    tmp_path: Path, ed25519_key: Any
) -> None:
    session = make_session(tmp_path / "evidence")
    checkpoint = session.checkpoint(actor="alice")
    data = session.approval_request(
        None, checkpoint, action="extend_ttl", rung=0,
        target=TargetRef(cluster="local", namespace="shop", kind="Pod", name="checkout", uid=UID),
        valid_for=timedelta(minutes=5),
        session_expires_at=session.info.expires_at + timedelta(minutes=10),
    )  # fmt: skip
    path = tmp_path / "extend.json"
    path.write_bytes(data)
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(path), "--key", str(key)])
    assert result.exit_code == 0, result.output
    assert "session expires: 2026-01-02T03:44:05Z" in result.output
    assert "proposal: none" in result.output


def test_approve_writes_to_out(request_file: Path, ed25519_key: Any, tmp_path: Path) -> None:
    key = ed25519_key(tmp_path, "alice")
    out = tmp_path / "chosen.sig"
    result = runner.invoke(
        cli.app, ["approve", str(request_file), "--key", str(key), "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert out.is_file()
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_does_not_overwrite_a_signature(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    out = tmp_path / "taken.sig"
    out.write_bytes(b"keep me")
    result = runner.invoke(
        cli.app, ["approve", str(request_file), "--key", str(key), "--out", str(out)]
    )
    assert result.exit_code != 0
    assert "already exists" in result.output
    assert out.read_bytes() == b"keep me"


@pytest.mark.parametrize(
    "mutate",
    [lambda b: b"\xef\xbb\xbf" + b, lambda b: b.replace(b",", b",\r\n"), lambda b: b + b"\n",
     lambda b: b + b"\r\n"],
    ids=["bom", "crlf", "trailing-lf", "trailing-crlf"],
)  # fmt: skip
def test_approve_refuses_non_canonical_bytes_and_signs_nothing(
    mutate: Any, request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    request_file.write_bytes(mutate(request_file.read_bytes()))
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code != 0
    assert "not canonical" in result.output
    assert not Path(str(request_file) + ".sig").exists()


@pytest.mark.parametrize("data", [b"not json", b"{}", b'{"v":1}', b"\xff\xfe"])
def test_approve_refuses_an_invalid_payload(
    data: bytes, request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    request_file.write_bytes(data)
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code != 0
    assert "not a valid approval payload" in result.output
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_with_a_missing_key_fails_cleanly(request_file: Path, tmp_path: Path) -> None:
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(tmp_path / "nope")])
    assert result.exit_code == 1
    assert "key file was not found" in result.output
    assert "Traceback" not in result.output
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_with_a_missing_request_fails_cleanly(ed25519_key: Any, tmp_path: Path) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(tmp_path / "nope.json"), "--key", str(key)])
    assert result.exit_code == 1
    assert "cannot read the request" in result.output
    assert "Traceback" not in result.output


def test_approve_reports_a_key_ssh_keygen_refuses(request_file: Path, tmp_path: Path) -> None:
    bogus = tmp_path / "bogus"
    bogus.write_text("not a key")
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(bogus)])
    assert result.exit_code == 1
    assert "signing failed" in result.output
    assert "Traceback" not in result.output


def test_approve_reports_a_missing_ssh_keygen(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519_key(tmp_path, "alice")

    def missing(payload: bytes, key: Path) -> bytes:
        raise sshsig.SshKeygenMissing("gone")

    monkeypatch.setattr(sshsig, "sign", missing)
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 1
    assert "ssh-keygen was not found" in result.output


def test_approve_fails_closed_with_an_untrusted_ssh_keygen(
    request_file: Path, ed25519_key: Any, tmp_path: Path, untrusted_ssh_keygen: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 1
    assert "signer_tool_untrusted" in result.output
    assert HOSTILE_MARKER not in result.output
    assert "Traceback" not in result.output
    assert not request_file.with_name(request_file.name + ".sig").exists()


def test_approve_reports_an_oserror_while_signing(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519_key(tmp_path, "alice")

    def broken(payload: bytes, key: Path) -> bytes:
        raise PermissionError("secret path")

    monkeypatch.setattr(sshsig, "sign", broken)
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 1
    assert "signing failed" in result.output
    assert "secret path" not in result.output


def test_approve_reports_an_unwritable_signature_path(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    out = tmp_path / "no-such-folder" / "x.sig"
    result = runner.invoke(
        cli.app, ["approve", str(request_file), "--key", str(key), "--out", str(out)]
    )
    assert result.exit_code == 1
    assert "cannot write the signature" in result.output
    assert "Traceback" not in result.output


def test_approve_calls_json_valid_but_not_canonical_only_when_it_is(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    data = json.loads(request_file.read_bytes())
    data["rung"] = 9  # canonical but outside the schema
    from bladerunner.hunt.canonical import canonical

    request_file.write_bytes(canonical(data))
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code != 0
    assert "not a valid approval payload" in result.output


# --- watch ------------------------------------------------------------------------------


def test_watch_still_runs_in_observe(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class FakeOrchestrator:
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)

        async def run(self) -> None:
            return None

    monkeypatch.setattr(cli, "Orchestrator", FakeOrchestrator)
    result = runner.invoke(cli.app, ["watch", "4242", "--agent-id", "a1"])
    assert result.exit_code == 0, result.output
    assert seen["mode"] == "observe"


def _forbid_construction(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    built: list[str] = []

    def make(name: str) -> type:
        class Forbidden:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                built.append(name)
                raise AssertionError(f"{name} was built")

        return Forbidden

    for name in (
        "ProcessSensor",
        "RuleBasedDetector",
        "AnomalyDetector",
        "LogOnlyActuator",
        "Orchestrator",
    ):
        monkeypatch.setattr(cli, name, make(name))
    return built


def test_watch_refuses_enforce_before_building_anything(monkeypatch: pytest.MonkeyPatch) -> None:
    built = _forbid_construction(monkeypatch)
    result = runner.invoke(cli.app, ["watch", "4242", "--mode", "enforce"])
    assert result.exit_code == 1
    assert "enforce is disabled until the policy-engine path exists" in result.output
    assert built == []


@pytest.mark.parametrize("mode", ["monitor", "typo", "", "Observe"])
def test_watch_refuses_an_unknown_mode_before_building_anything(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    built = _forbid_construction(monkeypatch)
    result = runner.invoke(cli.app, ["watch", "4242", "--mode", mode])
    assert result.exit_code == 1
    assert "unknown mode" in result.output
    assert built == []


def test_watch_has_no_process_killer_wired() -> None:
    assert not hasattr(cli, "ProcessKillerActuator")


def test_watch_wires_no_kill_actuator_to_a_process(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class FakeOrchestrator:
        def __init__(self, **kwargs: Any) -> None:
            seen.update(kwargs)

        async def run(self) -> None:
            return None

    monkeypatch.setattr(cli, "Orchestrator", FakeOrchestrator)
    result = runner.invoke(cli.app, ["watch", "4242"])
    assert result.exit_code == 0, result.output
    assert all(type(a).__name__ == "LogOnlyActuator" for a in seen["actuators"].values())


def test_watch_reports_a_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    class Interrupted:
        def __init__(self, **kwargs: Any) -> None: ...

        async def run(self) -> None:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "Orchestrator", Interrupted)
    result = runner.invoke(cli.app, ["watch", "4242"])
    assert result.exit_code == 0
    assert "Detenido" in result.output


def test_the_app_needs_a_subcommand() -> None:
    result = runner.invoke(cli.app, ["4242"])
    assert result.exit_code != 0


# --- Review round 1 ---------------------------------------------------------------------

BAD_ACTIONS = [
    "quar\x1b[2Jantine",
    "a\nb",
    "quarantín",
    "Quarantine",
    "1abc",
    "a" * 65,
    "a b",
    "a\n",
]


@pytest.mark.parametrize("action", BAD_ACTIONS)
def test_an_action_must_be_an_identifier(action: str) -> None:
    from pydantic import ValidationError

    from bladerunner.approval.payload import PayloadError
    from bladerunner.hunt.canonical import canonical

    data = json.loads(request_bytes_cache())
    data["action"] = action
    with pytest.raises(PayloadError):
        parse_payload(canonical(data))
    with pytest.raises(ValidationError):
        from bladerunner.hunt.proposals import ProposalRecord

        ProposalRecord(
            proposal_id="pr-1",
            **{**dict(DRAFT), "action": action},  # type: ignore[arg-type]
        )


_CACHE: list[bytes] = []


def request_bytes_cache() -> bytes:
    if not _CACHE:
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            _CACHE.append(request_bytes(Path(folder)))
    return _CACHE[0]


def test_approve_refuses_a_hostile_action_and_never_echoes_it(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    from bladerunner.hunt.canonical import canonical

    key = ed25519_key(tmp_path, "alice")
    data = json.loads(request_file.read_bytes())
    data["action"] = "quarantine\x1b[2J"
    request_file.write_bytes(canonical(data))
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code != 0
    assert "\x1b" not in result.output
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_shows_the_summary_before_it_signs(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519_key(tmp_path, "alice")

    def failing(payload: bytes, key: Path) -> bytes:
        raise sshsig.SshKeygenFailed("no")

    monkeypatch.setattr(sshsig, "sign", failing)
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 1
    assert "quarantine" in result.output and f"uid={UID}" in result.output
    assert result.output.index("quarantine") < result.output.index("signing failed")
    assert not Path(str(request_file) + ".sig").exists()


def test_a_failed_write_leaves_no_partial_signature(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import builtins

    key = ed25519_key(tmp_path, "alice")
    real_open = builtins.open

    class Failing:
        def __init__(self, handle: Any) -> None:
            self.handle = handle

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            self.handle.close()

        def write(self, data: bytes) -> int:
            raise OSError("disk full")

    def fake_open(path: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(path, mode, *args, **kwargs)
        return Failing(handle) if mode == "xb" else handle

    monkeypatch.setattr(builtins, "open", fake_open)
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 1
    assert "cannot write the signature" in result.output
    assert not Path(str(request_file) + ".sig").exists()


def test_out_equal_to_the_request_is_refused(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    before = request_file.read_bytes()
    result = runner.invoke(
        cli.app, ["approve", str(request_file), "--key", str(key), "--out", str(request_file)]
    )
    assert result.exit_code != 0
    assert request_file.read_bytes() == before


def test_a_key_that_is_a_directory_fails_cleanly(request_file: Path, tmp_path: Path) -> None:
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(tmp_path)])
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert not Path(str(request_file) + ".sig").exists()
