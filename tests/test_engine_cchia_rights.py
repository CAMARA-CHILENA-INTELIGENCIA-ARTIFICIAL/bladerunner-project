# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What the engine does with the state of CCHIA's rights in the granter's answer (TASK-034, review
of e4 part 1, M-2 and M-5): it records it (``cchia_rights``) and never sends the grant again for it."""

from __future__ import annotations

import threading
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from bladerunner.hunt.evidence import timeline
from bladerunner.hunt.lifecycle import Event
from bladerunner.hunt.session import EvidenceError, HuntSession
from bladerunner.policy.remote import read_grant_answer
from tests.test_engine_session_grants import Rig, accept_extension


def _answering(rig: Rig, **codes: str) -> None:
    """The rig's granter, which also answers CCHIA's state for the actions in ``codes``."""
    plain = rig.granter

    def post(url: str, envelope: bytes, timeout_s: float) -> tuple[Any, ...]:
        answer = plain(url, envelope, timeout_s)
        code = codes.get(plain.orders[-1]["action"])
        return answer if code is None else (*answer, None, None, code)[:5]

    rig.grants._post = post


def _rights(tmp_path: Path, session: HuntSession, count: int) -> list[dict[str, Any]]:
    """The ``cchia_rights`` events, waited for: the sender's thread never writes them itself."""
    deadline = time.monotonic() + 10
    while True:
        events = timeline(tmp_path / "evidence" / session.info.session_id, source="session")
        found = [e["payload"] for e in events if e["type"] == "cchia_rights"]
        if len(found) >= count or time.monotonic() > deadline:
            return found
        time.sleep(0.01)


def test_the_state_of_cchias_rights_is_recorded_and_the_grant_is_not_sent_again(
    tmp_path: Path,
) -> None:
    rig = Rig(tmp_path)
    _answering(rig, grant_observe="api_error_403")
    session = rig.open()
    until = int(session.expires_at.timestamp())
    rig.send()
    assert _rights(tmp_path, session, 1) == [
        {"order": "grant_observe", "outcome": "api_error_403", "expires_at": until}
    ]
    time.sleep(0.6)  # past the first backoff of a lost grant
    assert [action for _, action, _ in rig.send()] == ["grant_observe"]
    assert rig.grants.outcomes() == [(session.info.session_id, "grant_observe", "granted")]


def test_an_extensions_is_recorded_with_its_new_expiry(tmp_path: Path) -> None:
    rig = Rig(tmp_path, extension_verifiers=accept_extension)
    _answering(rig, grant_observe="granted", regrant="unanswered")
    session = rig.open()
    rig.send()
    _rights(tmp_path, session, 1)
    rig.sessions.extend(
        session.info.session_id, timedelta(minutes=10), actor="alice", approval=object()
    )
    rig.send()
    until = int(session.expires_at.timestamp())
    assert _rights(tmp_path, session, 2)[1] == {
        "order": "regrant",
        "outcome": "unanswered",
        "expires_at": until,
    }


def test_a_granter_that_says_nothing_of_cchia_records_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    session = rig.open()
    rig.send()
    assert _rights(tmp_path, session, 0) == []


def test_a_state_that_cannot_be_recorded_is_logged_and_stops_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    rig = Rig(tmp_path)
    _answering(rig, grant_observe="granted")
    session = rig.open()
    session.apply(Event.ABORT, actor="alice", detail="operator")
    rig.grants.send_pending()
    deadline = time.monotonic() + 10
    while "cchia" not in caplog.text and time.monotonic() < deadline:
        time.sleep(0.01)
    assert "the state of cchia's rights was not recorded" in caplog.text
    assert ("grant_observe", "granted") in [(a, o) for _, a, o in rig.grants.outcomes()]


def test_a_listener_that_fails_does_not_lose_the_grant(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    _answering(rig, grant_observe="granted")
    session_id = rig.open().info.session_id

    def broken(action: str, outcome: str, expires_at: int) -> None:
        raise RuntimeError("x")

    rig.grants._cchia_listeners[session_id] = broken
    rig.send()
    assert rig.grants.outcomes() == [(session_id, "grant_observe", "granted")]


def test_the_state_waits_for_no_cchia_pass(tmp_path: Path) -> None:
    """The grant's answer comes while the before-pass runs: the sender's thread goes on, and the
    pass writes the state when it ends."""
    running, finish = threading.Event(), threading.Event()

    def assessor(phase: str, *_: object, **__: object) -> tuple[str, dict[str, object]]:
        running.set()
        assert finish.wait(10)
        return "cchia_unavailable", {"status": "no_evidence", "reason": "x"}

    rig = Rig(tmp_path, assessor=assessor)
    _answering(rig, grant_observe="granted")
    opened: list[HuntSession] = []
    opening = threading.Thread(target=lambda: opened.append(rig.open()))
    opening.start()
    assert running.wait(10)
    started = time.monotonic()
    rig.send()
    assert time.monotonic() - started < 5
    finish.set()
    opening.join(10)
    assert len(_rights(tmp_path, opened[0], 1)) == 1


@pytest.mark.parametrize(
    ("order", "outcome", "expires_at"),
    [("revoke", "granted", 10), ("regrant", "Free text", 10), ("regrant", "granted", 0)],
)
def test_a_malformed_state_is_never_written(
    tmp_path: Path, order: str, outcome: str, expires_at: int
) -> None:
    session = Rig(tmp_path).open()
    with pytest.raises(ValueError):
        session.record_cchia_rights(order, outcome, expires_at)


def test_a_closed_session_takes_no_state(tmp_path: Path) -> None:
    session = Rig(tmp_path).open()
    session.apply(Event.ABORT, actor="alice", detail="operator")
    with pytest.raises(EvidenceError):
        session.record_cchia_rights("regrant", "granted", 10)


def test_cchias_state_is_read_from_the_answer() -> None:
    assert read_grant_answer({"ok": True, "detail": "granted", "cchia": "busy"})[4] == "busy"
    refused = read_grant_answer({"ok": False, "detail": "scope_changed", "cchia": "regranted"})
    assert refused == (False, "scope_changed", None, None, "regranted")
    for cchia in (None, 3, "Free text", ""):
        with pytest.raises(ValueError):
            read_grant_answer({"ok": True, "detail": "granted", "cchia": cchia})


def test_no_observation_passes_for_the_state_of_cchias_rights(tmp_path: Path) -> None:
    session = Rig(tmp_path).open()
    with pytest.raises(ValueError):
        session.record("kube-logs", "cchia_rights", {"order": "regrant", "outcome": "granted"})
