# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Every hunt session is opened under a policy: its allow-list, its hash and its limits."""

from __future__ import annotations

import dataclasses
import inspect
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bladerunner.hunt import session as session_module
from bladerunner.hunt.clock import ManualClock
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.proposals import ApprovalRequest, PolicyRef
from bladerunner.hunt.session import (
    ExtensionRejected,
    HuntSession,
    Mode,
    Scope,
    ScopeNotHuntable,
    SessionInfo,
    Trigger,
)
from tests.hunt_fakes import TEST_POLICY, FakeRecorder

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
TTL = timedelta(minutes=30)
SCOPE = Scope(namespace="agents", kind="Pod", name="suspect-0")
OUTSIDE = Scope(namespace="kube-system", kind="Pod", name="coredns-0")
REQUEST = ApprovalRequest(b"payload", (b"signature",))


def _accept(*args: object) -> bool:
    return True


def open_session(**options: Any) -> HuntSession:
    defaults: dict[str, Any] = {
        "scope": SCOPE,
        "ttl": TTL,
        "opened_by": "alice",
        "open_recorder": lambda info: FakeRecorder(),
        "policy": TEST_POLICY,
        "clock": ManualClock(START, 1000.0),
    }
    return HuntSession(**{**defaults, **options})


# --- The policy is required --------------------------------------------------------------


def test_policy_is_a_required_keyword_only_argument() -> None:
    parameter = inspect.signature(HuntSession).parameters["policy"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.parametrize(
    ("mode", "trigger"),
    [
        (Mode.OBSERVE, Trigger.OPERATOR),
        (Mode.OBSERVE, Trigger.TRIPWIRE),
        (Mode.ENFORCE, Trigger.OPERATOR),
    ],
)
def test_a_session_without_a_policy_is_not_opened(mode: Mode, trigger: Trigger) -> None:
    opened: list[SessionInfo] = []
    with pytest.raises(TypeError):
        HuntSession(  # type: ignore[call-arg]
            SCOPE,
            TTL,
            opened_by="alice",
            open_recorder=lambda info: opened.append(info) or FakeRecorder(),
            mode=mode,
            trigger=trigger,
        )
    assert opened == []


class _SubPolicy(PolicyRef):
    pass


@pytest.mark.parametrize(
    "policy",
    [
        None,
        "test.1",
        {f.name: getattr(TEST_POLICY, f.name) for f in dataclasses.fields(TEST_POLICY)},
        SimpleNamespace(
            **{f.name: getattr(TEST_POLICY, f.name) for f in dataclasses.fields(TEST_POLICY)}
        ),
        _SubPolicy(
            TEST_POLICY.version,
            TEST_POLICY.sha256,
            TEST_POLICY.huntable,
            dict(TEST_POLICY.deadlines),
            TEST_POLICY.max_extensions,
        ),
    ],
    ids=["none", "text", "dict", "duck-typed", "subclass"],
)
def test_only_a_policy_ref_is_a_policy(policy: object) -> None:
    opened: list[SessionInfo] = []
    with pytest.raises(TypeError, match="policy must be a PolicyRef"):
        open_session(
            policy=policy, open_recorder=lambda info: opened.append(info) or FakeRecorder()
        )
    assert opened == []


# --- The allow-list ----------------------------------------------------------------------


def test_scope_not_huntable_is_a_value_error() -> None:
    assert issubclass(ScopeNotHuntable, ValueError)


@pytest.mark.parametrize("mode", list(Mode))
def test_a_scope_outside_the_allow_list_fails_before_the_evidence_exists(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, mode: Mode
) -> None:
    calls: list[SessionInfo] = []

    def open_recorder(info: SessionInfo) -> EvidenceStore:
        calls.append(info)
        return EvidenceStore(tmp_path, info)

    with (
        caplog.at_level(logging.WARNING, logger=session_module.__name__),
        pytest.raises(ScopeNotHuntable, match="kube-system"),
    ):
        open_session(scope=OUTSIDE, open_recorder=open_recorder, mode=mode)
    assert calls == []
    assert list(tmp_path.iterdir()) == []
    [record] = [r for r in caplog.records if r.name == session_module.__name__]
    assert record.levelno == logging.WARNING
    assert "kube-system" in record.getMessage()
    assert TEST_POLICY.version in record.getMessage()


def test_a_tripwire_session_outside_the_allow_list_is_not_opened() -> None:
    calls: list[SessionInfo] = []
    with pytest.raises(ScopeNotHuntable):
        open_session(
            scope=OUTSIDE,
            trigger=Trigger.TRIPWIRE,
            open_recorder=lambda info: calls.append(info) or FakeRecorder(),
        )
    assert calls == []


def test_a_namespace_in_the_allow_list_opens() -> None:
    policy = dataclasses.replace(TEST_POLICY, huntable=frozenset({"kube-system"}))
    session = open_session(scope=OUTSIDE, policy=policy)
    assert session.info.scope == OUTSIDE
    with pytest.raises(ScopeNotHuntable):
        open_session(policy=policy)  # "agents" is no longer in it


# --- What the session records about its policy ------------------------------------------


def test_the_session_keeps_its_policy_read_only() -> None:
    session = open_session()
    assert session.policy is TEST_POLICY
    with pytest.raises(AttributeError):
        session.policy = TEST_POLICY  # type: ignore[misc]


def test_session_json_records_the_policy_version_and_hash(tmp_path: Path) -> None:
    clock = ManualClock(START, 1000.0)
    session = open_session(
        open_recorder=lambda info: EvidenceStore(tmp_path, info, clock=clock), clock=clock
    )
    assert (session.info.policy_version, session.info.policy_sha256) == (
        TEST_POLICY.version,
        TEST_POLICY.sha256,
    )
    folder = tmp_path / session.info.session_id
    stored = json.loads((folder / "session.json").read_bytes())
    assert stored["policy_version"] == TEST_POLICY.version
    assert stored["policy_sha256"] == TEST_POLICY.sha256
    assert SessionInfo.model_validate(stored) == session.info
    session.apply(Event.ABORT, actor="alice")
    assert verify_evidence(folder, expected_manifest_sha256=session.manifest_sha256) == []


# --- Extensions ----------------------------------------------------------------------------


@pytest.mark.parametrize("allowed", [0, 1, 2])
def test_the_policy_sets_how_many_extensions_a_session_takes(allowed: int) -> None:
    policy = dataclasses.replace(TEST_POLICY, max_extensions=allowed)
    calls: list[object] = []
    session = open_session(policy=policy, verify_extension=lambda *a: calls.append(a) is None)
    for _ in range(allowed):
        session.extend_ttl(timedelta(minutes=1), actor="alice", approval=REQUEST)
    with pytest.raises(ExtensionRejected, match=f"too many extensions: {allowed} at most"):
        session.extend_ttl(timedelta(minutes=1), actor="alice", approval=REQUEST)
    assert len(calls) == allowed
    assert session.expires_at == START + TTL + timedelta(minutes=allowed)


def test_the_module_cap_bounds_the_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "MAX_EXTENSIONS", 1)
    session = open_session(verify_extension=_accept)  # the policy allows 4
    session.extend_ttl(timedelta(minutes=1), actor="alice", approval=REQUEST)
    with pytest.raises(ExtensionRejected, match="too many extensions: 1 at most"):
        session.extend_ttl(timedelta(minutes=1), actor="alice", approval=REQUEST)
