# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The controller's sessions (C16, carried from the c3 review I2): in production each session's
evidence store gets its own redaction worker, so redaction runs out of the controller's process
and a hostile observation in one session can delay or lose only that session's evidence."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from bladerunner.controller.sessions import (
    SessionLimit,
    SessionRegistry,
    redacted_evidence,
)
from bladerunner.hunt.evidence import EvidenceStore
from bladerunner.hunt.lifecycle import Event, State
from bladerunner.hunt.redaction_worker import RedactionWorker
from bladerunner.hunt.session import Mode
from tests.test_policy_engine import POLICY

TTL = timedelta(minutes=30)


def _open(registry: SessionRegistry, name: str = "agent-0", **options: object):  # type: ignore[no-untyped-def]
    return registry.open(
        namespace="agents", kind="Pod", name=name, ttl=TTL, opened_by="alice", **options
    )


def test_each_session_store_gets_its_own_redaction_worker(tmp_path: Path) -> None:
    registry = SessionRegistry(policy=POLICY, evidence_root=tmp_path, cluster="kind-bladerunner")
    first, second = _open(registry, "agent-0"), _open(registry, "agent-1")
    try:
        stores = [first._recorder, second._recorder]
        assert all(type(store) is EvidenceStore for store in stores)
        workers = [store._worker for store in stores]  # type: ignore[union-attr]
        assert all(type(worker) is RedactionWorker for worker in workers)
        assert workers[0] is not workers[1]
    finally:
        for session in (first, second):
            session.apply(Event.ABORT, actor="alice")


def test_a_session_opens_in_observe_on_the_configured_cluster(tmp_path: Path) -> None:
    registry = SessionRegistry(policy=POLICY, evidence_root=tmp_path, cluster="kind-bladerunner")
    session = _open(registry)
    try:
        assert session.info.mode is Mode.OBSERVE
        assert session.info.scope.cluster == "kind-bladerunner"
        assert session.info.policy_sha256 == POLICY.sha256
        assert registry.get(session.info.session_id) is session
        assert registry.summary() == [
            {"session_id": session.info.session_id, "state": session.state.value}
        ]
    finally:
        session.apply(Event.ABORT, actor="alice")
    assert session.state is State.CLOSED
    assert registry.summary() == []  # a closed session is dropped
    assert registry.get(session.info.session_id) is None


def test_the_number_of_open_sessions_is_bounded(tmp_path: Path) -> None:
    registry = SessionRegistry(
        policy=POLICY, evidence_root=tmp_path, cluster="kind-bladerunner", max_sessions=1
    )
    session = _open(registry)
    try:
        with pytest.raises(SessionLimit):
            _open(registry, "agent-1")
    finally:
        session.apply(Event.ABORT, actor="alice")
    _open(registry, "agent-2").apply(Event.ABORT, actor="alice")  # room again


def test_the_store_factory_is_the_production_one(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from bladerunner.hunt.session import Scope, SessionInfo, Trigger

    now = datetime(2026, 12, 10, tzinfo=timezone.utc)
    info = SessionInfo(
        session_id="hs-0123456789abcdef",
        scope=Scope(namespace="agents", kind="Pod", name="agent-0"),
        mode=Mode.OBSERVE,
        trigger=Trigger.OPERATOR,
        opened_by="alice",
        created_at=now,
        expires_at=now + TTL,
        policy_version=POLICY.version,
        policy_sha256=POLICY.sha256,
    )
    store = redacted_evidence(tmp_path)(info)
    assert type(store._worker) is RedactionWorker
    store.stop_redaction()


def test_the_registry_checks_what_it_is_given(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        SessionRegistry(policy=POLICY, evidence_root=tmp_path, cluster="Not A Label")
    with pytest.raises(ValueError):
        SessionRegistry(policy=POLICY, evidence_root=tmp_path, cluster="c", max_sessions=0)
