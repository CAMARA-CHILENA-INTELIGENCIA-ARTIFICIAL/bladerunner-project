# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The ``approve`` and ``watch`` commands, and the bytes ``HuntSession.approval_request`` makes."""

from __future__ import annotations

import dataclasses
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


def evidence_of(request: Path) -> Path:
    """The session folder that the request next to it was made in."""
    return next((request.parent / "evidence").iterdir())


def approve_args(request: Path, key: Path, *more: str, yes: bool = True) -> list[str]:
    """``approve`` with the request's evidence, confirmed with ``--yes`` unless ``yes`` is False."""
    return [
        "approve", str(request), "--key", str(key), "--evidence", str(evidence_of(request)),
        *(["--yes"] if yes else []), *more,
    ]  # fmt: skip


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


def test_approval_request_refuses_a_proposal_this_session_never_opened(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    record = open_proposal(session, DRAFT, actor="engine")
    checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
    forged = dataclasses.replace(checkpoint, proposal_id="p-never-opened")
    with pytest.raises(ValueError, match="not opened by this session"):
        session.approval_request(
            "p-never-opened", forged, action="quarantine", rung=3, target=TARGET,
            valid_for=timedelta(minutes=5),
        )  # fmt: skip


# --- approve ----------------------------------------------------------------------------


def test_approve_signs_the_bytes_as_they_are(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(path, key))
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
    result = runner.invoke(cli.app, ["approve", str(path), "--key", str(key), "--yes"])
    assert result.exit_code == 0, result.output
    assert "session expires: 2026-01-02T03:44:05Z" in result.output
    assert "proposal: none" in result.output


def test_approve_writes_to_out(request_file: Path, ed25519_key: Any, tmp_path: Path) -> None:
    key = ed25519_key(tmp_path, "alice")
    out = tmp_path / "chosen.sig"
    result = runner.invoke(cli.app, approve_args(request_file, key, "--out", str(out)))
    assert result.exit_code == 0, result.output
    assert out.is_file()
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_does_not_overwrite_a_signature(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    out = tmp_path / "taken.sig"
    out.write_bytes(b"keep me")
    result = runner.invoke(cli.app, approve_args(request_file, key, "--out", str(out)))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
    assert result.exit_code != 0
    assert "not canonical" in result.output
    assert not Path(str(request_file) + ".sig").exists()


@pytest.mark.parametrize("data", [b"not json", b"{}", b'{"v":1}', b"\xff\xfe"])
def test_approve_refuses_an_invalid_payload(
    data: bytes, request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    request_file.write_bytes(data)
    result = runner.invoke(cli.app, approve_args(request_file, key))
    assert result.exit_code != 0
    assert "not a valid approval payload" in result.output
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_with_a_missing_key_fails_cleanly(request_file: Path, tmp_path: Path) -> None:
    result = runner.invoke(cli.app, approve_args(request_file, tmp_path / "nope"))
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
    result = runner.invoke(cli.app, approve_args(request_file, bogus))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
    assert result.exit_code == 1
    assert "ssh-keygen was not found" in result.output


def test_approve_fails_closed_with_an_untrusted_ssh_keygen(
    request_file: Path, ed25519_key: Any, tmp_path: Path, untrusted_ssh_keygen: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
    assert result.exit_code == 1
    assert "signing failed" in result.output
    assert "secret path" not in result.output


def test_approve_reports_an_unwritable_signature_path(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    out = tmp_path / "no-such-folder" / "x.sig"
    result = runner.invoke(cli.app, approve_args(request_file, key, "--out", str(out)))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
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
    result = runner.invoke(cli.app, approve_args(request_file, key))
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


# --- The verdicts the operator signs (ADR-012) --------------------------------------------

VERDICTS = [
    {"detector": "egress_burst", "verdict": "suspicious", "evidence_refs": ["events/000001"]},
    {"detector": "credential_use", "verdict": "malicious", "evidence_refs": ["a", "b"]},
]


def verdict_request(tmp_path: Path, verdicts: list[dict[str, Any]]) -> Path:
    """A request for a proposal opened with ``verdicts``, in ``tmp_path/evidence``."""
    session = make_session(tmp_path / "evidence")
    record = open_proposal(session, DRAFT, actor="engine", corroborations=verdicts)
    checkpoint = session.checkpoint(actor="alice", proposal_id=record.proposal_id)
    data = session.approval_request(
        record.proposal_id, checkpoint, action="quarantine", rung=3, target=TARGET,
        valid_for=timedelta(minutes=5),
    )  # fmt: skip
    path = tmp_path / "request.json"
    path.write_bytes(data)
    return path


def proposal_opened(folder: Path) -> tuple[Path, dict[str, Any]]:
    for name in sorted((folder / "events").iterdir()):
        event = json.loads(name.read_bytes())
        if event["source"] == "session" and event["type"] == "proposal_opened":
            return name, event
    raise AssertionError("no proposal_opened")


def test_approval_request_signs_the_hash_of_the_recorded_verdicts(tmp_path: Path) -> None:
    from bladerunner.hunt.corroborations import corroborations_sha256

    path = verdict_request(tmp_path, VERDICTS)
    payload = parse_payload(path.read_bytes())
    assert payload.v == 2
    assert payload.corroborations_sha256 == corroborations_sha256(VERDICTS)
    recorded = proposal_opened(evidence_of(path))[1]["payload"]["corroborations"]
    assert payload.corroborations_sha256 == corroborations_sha256(recorded)


def test_approval_request_without_verdicts_signs_the_empty_list(tmp_path: Path) -> None:
    import hashlib

    payload = parse_payload(verdict_request(tmp_path, []).read_bytes())
    assert payload.corroborations_sha256 == hashlib.sha256(b"[]").hexdigest()


def test_approval_request_for_an_extension_signs_no_verdicts(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    checkpoint = session.checkpoint(actor="alice")
    data = session.approval_request(
        None, checkpoint, action="extend_ttl", rung=0,
        target=TargetRef(cluster="local", namespace="shop", kind="Pod", name="checkout", uid=UID),
        valid_for=timedelta(minutes=5),
        session_expires_at=session.info.expires_at + timedelta(minutes=10),
    )  # fmt: skip
    assert parse_payload(data).corroborations_sha256 is None


def test_approve_shows_each_verdict_before_signing(tmp_path: Path, ed25519_key: Any) -> None:
    path = verdict_request(tmp_path, VERDICTS)
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key))
    assert result.exit_code == 0, result.output
    out = result.output
    signed_at = out.index("signature written")
    assert "declared by the proposer" in out
    for text in (
        'detector="egress_burst"', 'verdict="suspicious"', '"events/000001"',
        'detector="credential_use"', 'verdict="malicious"', '["a", "b"]',
    ):  # fmt: skip
        assert text in out
        assert out.index(text) < signed_at
    assert out.index("egress_burst") < out.index("credential_use")  # in proposal order


def test_the_verdicts_say_which_ones_a_detector_wrote(capsys: pytest.CaptureFixture[str]) -> None:
    recorded = [
        {**VERDICTS[0], "declared_by": "detectors"},
        {**VERDICTS[1], "declared_by": "proposer"},
    ]
    assert cli._show_verdicts(recorded, True)
    head, first, second = capsys.readouterr().out.splitlines()
    assert "2" in head and "declared by the proposer" not in head
    assert first.endswith("written by the engine's detector")
    assert second.endswith("declared by the proposer (no detector checked it)")


def test_approve_says_when_there_are_no_verdicts(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(request_file, key))
    assert result.exit_code == 0, result.output
    assert "corroborations: none" in result.output
    assert result.output.index("corroborations: none") < result.output.index("signature written")


def test_approve_refuses_a_proposal_without_evidence(
    request_file: Path, ed25519_key: Any, tmp_path: Path
) -> None:
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, ["approve", str(request_file), "--key", str(key)])
    assert result.exit_code == 1
    assert "--evidence" in result.output
    assert "nothing was signed" in result.output
    assert not Path(str(request_file) + ".sig").exists()


def test_approve_refuses_a_hash_of_other_verdicts(tmp_path: Path, ed25519_key: Any) -> None:
    from bladerunner.hunt.canonical import canonical
    from bladerunner.hunt.corroborations import corroborations_sha256

    path = verdict_request(tmp_path, VERDICTS)
    data = json.loads(path.read_bytes())
    data["corroborations_sha256"] = corroborations_sha256(VERDICTS[:1])
    path.write_bytes(canonical(data))
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key))
    assert result.exit_code == 1
    assert "corroborations" in result.output and "nothing was signed" in result.output
    assert "egress_burst" not in result.output  # nothing that does not match is shown
    assert not Path(str(path) + ".sig").exists()


def test_approve_refuses_verdicts_changed_in_the_evidence(tmp_path: Path, ed25519_key: Any) -> None:
    path = verdict_request(tmp_path, VERDICTS)
    name, event = proposal_opened(evidence_of(path))
    event["payload"]["corroborations"][0]["verdict"] = "benign"
    name.write_bytes(json.dumps(event).encode("utf-8"))
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key))
    assert result.exit_code == 1
    assert "nothing was signed" in result.output
    assert "benign" not in result.output
    assert not Path(str(path) + ".sig").exists()


@pytest.mark.parametrize("where", ["other-session", "missing", "no-proposal"])
def test_approve_refuses_evidence_that_is_not_the_requests(
    where: str, tmp_path: Path, ed25519_key: Any
) -> None:
    from bladerunner.hunt.canonical import canonical

    path = verdict_request(tmp_path, VERDICTS)
    folder = evidence_of(path)
    if where == "other-session":
        moved = folder.with_name("hs-0000000000000abc")
        folder.rename(moved)
        folder = moved
    elif where == "missing":
        folder = folder.with_name("hs-0000000000000abc")
    else:
        data = json.loads(path.read_bytes())
        data["proposal_id"] = "pr-9"
        path.write_bytes(canonical(data))
    key = ed25519_key(tmp_path, "alice")
    args = ["approve", str(path), "--key", str(key), "--evidence", str(folder)]
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 1, result.output
    assert "nothing was signed" in result.output
    assert "Traceback" not in result.output
    assert not Path(str(path) + ".sig").exists()


def test_approve_escapes_hostile_verdicts(
    tmp_path: Path, ed25519_key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = "evil\x1b[2J\r\nsignature written to ok.sig\u202e\x7f\x00"
    verdicts = [
        {"detector": hostile, "verdict": 'say "yes"\\', "evidence_refs": ["\x1b]0;x\x07"]},
        {"detector": "long", "verdict": "v" * 5000, "evidence_refs": []},
    ]
    path = verdict_request(tmp_path, verdicts)

    def failing(payload: bytes, key: Path) -> bytes:
        raise sshsig.SshKeygenFailed("no")

    monkeypatch.setattr(sshsig, "sign", failing)
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key))
    out = result.output
    assert "signing failed" in out  # it got as far as signing: the verdicts were shown
    for raw in ("\x1b", "\r", "\u202e", "\x7f", "\x00", "\x07"):
        assert raw not in out
    assert out.count("\n") == len(out.splitlines())  # no line broken by a verdict
    assert "signature written" not in out.replace("\\r\\nsignature written", "")
    assert "\\u001b" in out and "\\u202e" in out and '\\"yes\\"' in out
    assert max(len(line) for line in out.splitlines()) < 400
    assert out.isascii()


# --- Confirmation, the display cap and one read of the evidence (D18) ----------------------


YES, NO = "y" + chr(10), "n" + chr(10)


def _signature_of(request: Path) -> Path:
    return Path(str(request) + ".sig")


def test_approve_answered_no_signs_nothing(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519_key(tmp_path, "alice")
    monkeypatch.setattr(cli, "_interactive", lambda: True, raising=False)
    signed: list[bytes] = []
    monkeypatch.setattr(sshsig, "sign", lambda payload, key: signed.append(payload) or b"sig")
    result = runner.invoke(cli.app, approve_args(request_file, key, yes=False), input=NO)
    assert result.exit_code != 0
    assert "nothing was signed" in result.output
    assert signed == []
    assert not _signature_of(request_file).exists()


def test_approve_answered_yes_signs(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519_key(tmp_path, "alice")
    monkeypatch.setattr(cli, "_interactive", lambda: True, raising=False)
    result = runner.invoke(cli.app, approve_args(request_file, key, yes=False), input=YES)
    assert result.exit_code == 0, result.output
    assert _signature_of(request_file).exists()


def test_approve_without_a_terminal_and_without_yes_signs_nothing(
    request_file: Path, ed25519_key: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = ed25519_key(tmp_path, "alice")
    signed: list[bytes] = []
    monkeypatch.setattr(sshsig, "sign", lambda payload, key: signed.append(payload) or b"sig")
    # CliRunner gives no terminal; "y" on a pipe is not a confirmation.
    result = runner.invoke(cli.app, approve_args(request_file, key, yes=False), input=YES)
    assert result.exit_code != 0
    assert "nothing was signed" in result.output
    assert "--yes" in result.output
    assert signed == []
    assert not _signature_of(request_file).exists()


def test_interactive_means_a_terminal_on_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    class Stdin:
        def __init__(self, tty: bool) -> None:
            self.tty = tty

        def isatty(self) -> bool:
            return self.tty

    for tty in (True, False):
        monkeypatch.setattr(cli.sys, "stdin", Stdin(tty))
        assert cli._interactive() is tty


def _verdict_lines(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.startswith("  ")]


def test_a_verdict_with_64_refs_is_cut_and_not_signed_without_show_all(
    tmp_path: Path, ed25519_key: Any
) -> None:
    refs = [f"events/{n:06d}" for n in range(1, 65)]
    path = verdict_request(tmp_path, [{"detector": "d", "verdict": "v", "evidence_refs": refs}])
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key))
    assert result.exit_code != 0
    lines = _verdict_lines(result.output)
    assert 0 < len(lines) <= 64
    assert all(len(line) <= 200 + len("...(+9999 characters)") for line in lines)
    assert "(+" in lines[0]
    assert "--show-all" in result.output and "nothing was signed" in result.output
    assert not _signature_of(path).exists()


def test_show_all_prints_every_ref_and_signs(tmp_path: Path, ed25519_key: Any) -> None:
    refs = [f"events/{n:06d}" for n in range(1, 65)]
    path = verdict_request(tmp_path, [{"detector": "d", "verdict": "v", "evidence_refs": refs}])
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key, "--show-all"))
    assert result.exit_code == 0, result.output
    assert all(f'"{ref}"' in result.output for ref in refs)
    assert _signature_of(path).exists()


def test_more_than_64_verdicts_show_64_lines_and_are_not_signed_without_show_all(
    tmp_path: Path, ed25519_key: Any
) -> None:
    verdicts = [
        {"detector": f"d{n}", "verdict": "suspicious", "evidence_refs": []} for n in range(70)
    ]
    path = verdict_request(tmp_path, verdicts)
    key = ed25519_key(tmp_path, "alice")
    result = runner.invoke(cli.app, approve_args(path, key))
    assert result.exit_code != 0
    lines = _verdict_lines(result.output)
    assert len(lines) <= 65
    assert lines[-1].strip() == "(+6 more verdicts)"
    assert "nothing was signed" in result.output
    assert not _signature_of(path).exists()
    shown = runner.invoke(cli.app, approve_args(path, key, "--show-all"))
    assert shown.exit_code == 0, shown.output
    assert 'detector="d69"' in shown.output


def test_the_evidence_is_read_in_one_pass(
    tmp_path: Path, ed25519_key: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bladerunner.hunt import evidence as evidence_module

    path = verdict_request(tmp_path, VERDICTS)
    key = ed25519_key(tmp_path, "alice")
    reads: list[str] = []
    real = evidence_module._read

    def spy(file: Path) -> Any:
        reads.append(Path(file).name)
        return real(file)

    monkeypatch.setattr(evidence_module, "_read", spy)
    result = runner.invoke(cli.app, approve_args(path, key))
    assert result.exit_code == 0, result.output
    assert reads, "the evidence was not read"
    assert len(reads) == len(set(reads)), f"read twice: {sorted(reads)}"
